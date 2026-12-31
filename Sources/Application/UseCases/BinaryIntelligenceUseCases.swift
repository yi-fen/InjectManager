import Foundation

/// Coalesces identical in-flight analysis requests. It does not cache completed results; BIC's repository owns that responsibility.
private actor BinaryIntelligenceRequestCoalescer<Value: Sendable> {
    private var inFlight: [String: Task<Value, Error>] = [:]

    func value(for key: String, operation: @escaping @Sendable () async throws -> Value) async throws -> Value {
        if let existing = inFlight[key] { return try await existing.value }
        let task = Task { try await operation() }
        inFlight[key] = task
        do {
            let value = try await task.value
            inFlight[key] = nil
            return value
        } catch {
            inFlight[key] = nil
            throw error
        }
    }
}

/// Serializes analysis by canonical content identity, not by the exact requested capability set.
/// This lets a wider request observe evidence committed by an earlier narrower in-flight request.
private actor BinaryIntelligenceIdentityGate {
    private var held: Set<String> = []
    private var waiters: [String: [CheckedContinuation<Void, Never>]] = [:]

    func acquire(_ key: String) async {
        if held.insert(key).inserted { return }
        await withCheckedContinuation { continuation in
            waiters[key, default: []].append(continuation)
        }
    }

    func release(_ key: String) {
        if var queue = waiters[key], !queue.isEmpty {
            let next = queue.removeFirst()
            waiters[key] = queue.isEmpty ? nil : queue
            next.resume()
        } else {
            held.remove(key)
            waiters[key] = nil
        }
    }
}

/// The single Application entry for BIC requests. It owns lookup-first, incremental coverage,
/// freshness, force-refresh and request coalescing; it never makes E1-E9 business decisions.
public struct BinaryIntelligenceRequestCoordinator: BinaryIntelligenceGateway, Sendable {
    private let core: any BinaryIntelligencePort
    private let advancedCore: (any BinaryIntelligenceCorePort)?
    private let evidenceRepository: (any BinaryIntelligenceEvidenceRepository)?
    private let analyzerVersion: String
    private let coalescer: BinaryIntelligenceRequestCoalescer<BinaryEvidenceReport>
    private let identityGate: BinaryIntelligenceIdentityGate
    private let dyldIdentityGate: BinaryIntelligenceIdentityGate
    private let dyldCoalescer: BinaryIntelligenceRequestCoalescer<DyldSharedCacheEvidenceReport>
    private let analysisPolicy: BinaryIntelligenceAnalysisPolicy
    private let executionScheduler: BinaryIntelligenceExecutionScheduler

    public init(core: any BinaryIntelligencePort, evidenceRepository: (any BinaryIntelligenceEvidenceRepository)? = nil,
                analyzerVersion: String = DefaultBinaryIntelligenceCore.analyzerVersion,
                analysisPolicy: BinaryIntelligenceAnalysisPolicy = BinaryIntelligenceAnalysisPolicy()) {
        self.core = core
        self.advancedCore = core as? any BinaryIntelligenceCorePort
        self.evidenceRepository = evidenceRepository
        self.analyzerVersion = analyzerVersion
        // Build78-R1: evidence validity is content/analyzer/schema/capability identity based;
        // explicit invalidation is supported, and wall-clock TTL is not used for new evidence.
        self.coalescer = BinaryIntelligenceRequestCoalescer<BinaryEvidenceReport>()
        self.identityGate = BinaryIntelligenceIdentityGate()
        self.dyldIdentityGate = BinaryIntelligenceIdentityGate()
        self.dyldCoalescer = BinaryIntelligenceRequestCoalescer<DyldSharedCacheEvidenceReport>()
        self.analysisPolicy = analysisPolicy
        self.executionScheduler = BinaryIntelligenceExecutionScheduler()
    }

    /// Read every currently valid canonical BIC partition for the supplied content hash.
    /// No analysis permission is consulted here: every registered consumer has equal read access.
    public func readAllEvidence(contentSHA256: String, for consumer: BinaryIntelligenceConsumer,
                                now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        guard let evidenceRepository else { return [] }
        let normalized = contentSHA256.lowercased()
        guard normalized.count == 64, normalized.allSatisfy({ $0.isHexDigit }) else {
            throw BinaryIntelligenceError.malformedInput("BIC evidence read requires a 64-character SHA256 identity")
        }
        var result: [BinaryIntelligenceEvidenceRecord] = []
        let machOVersion = analyzerVersion
        for domain in [BinaryIntelligenceEvidenceRecord.Domain.machO, .objectiveCRuntime] {
            result.append(contentsOf: try await evidenceRepository.findAllCoverage(domain: domain,
                contentSHA256: normalized, analyzerVersion: machOVersion,
                schemaVersion: BinaryEvidenceReport.currentSchemaVersion, now: now))
        }
        result.append(contentsOf: try await evidenceRepository.findAllCoverage(domain: .dyldSharedCache,
            contentSHA256: normalized, analyzerVersion: "injectmanager-dyld-cache-header/0.1.0",
            schemaVersion: 1, now: now))
        return result.sorted {
            if $0.domain.rawValue != $1.domain.rawValue { return $0.domain.rawValue < $1.domain.rawValue }
            if $0.analyzedAt != $1.analyzedAt { return $0.analyzedAt > $1.analyzedAt }
            return $0.capabilities.map(\.rawValue).sorted().joined() < $1.capabilities.map(\.rawValue).sorted().joined()
        }
    }

    func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest) async throws -> DyldSharedCacheEvidenceReport {
        try await analyzeSharedCache(request, for: .dyldCacheScanner, mode: .readThrough)
    }

    func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode) async throws -> DyldSharedCacheEvidenceReport {
        try await analyzeSharedCache(request, for: .dyldCacheScanner, mode: mode)
    }

    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   for consumer: BinaryIntelligenceConsumer,
                                   mode: BinaryIntelligenceExecutionMode) async throws -> DyldSharedCacheEvidenceReport {
        guard let advancedCore else { throw BinaryIntelligenceError.unavailableCapability(.dyldSharedCache) }
        let digest = SHA256Hasher.hash(request.data)
        if let session = request.evidenceContext?.scanSession { try await evidenceRepository?.registerScanSession(session) }
        let version = "injectmanager-dyld-cache-header/0.1.0"
        let identityKey = "dyld|\(digest)|\(version)"
        await dyldIdentityGate.acquire(identityKey)
        do {
            try Task.checkCancellation()
            // Recheck canonical evidence after acquiring the identity gate. This closes the
            // race where a concurrent request invalidates evidence while another analysis runs.
            if mode == .readThrough, let evidenceRepository,
               let record = try await evidenceRepository.find(domain: .dyldSharedCache, contentSHA256: digest,
                    analyzerVersion: version, schemaVersion: 1, requiredCapabilities: [.dyldSharedCache], now: Date()),
               let cached = try? JSONDecoder().decode(DyldSharedCacheEvidenceReport.self, from: record.payload) {
                await dyldIdentityGate.release(identityKey)
                return Self.rebind(cached, inputID: request.inputID)
            }
            let key = "dyld|\(digest)|\(version)|\(mode.rawValue)"
            let analysisStartedAt = Date()
            let policyRequest = BinaryAnalysisRequest(inputID: request.inputID, relativePath: "dyld-cache", data: request.data,
                requestedCapabilities: [.dyldSharedCache], evidenceContext: request.evidenceContext,
                requestPriority: {
                    switch request.evidenceContext?.scanSession?.trigger {
                    case .pageEntry: return .background
                    case .userRefresh: return .userInitiated
                    case .detailEntry: return .userInitiated
                    case .injectionPreparation: return .critical
                    case nil: return .normal
                    }
                }())
            let decision = try analysisPolicy.evaluate(request: policyRequest, consumer: consumer,
                capabilities: [.dyldSharedCache], mode: mode)
            let report = try await dyldCoalescer.value(for: key) {
                try await self.executionScheduler.acquire(limit: decision.limits.maximumConcurrentAnalyses,
                    priority: policyRequest.requestPriority)
                do {
                    try Task.checkCancellation()
                    let boundedRequest = DyldSharedCacheAnalysisRequest(inputID: request.inputID, data: request.data,
                        evidenceContext: request.evidenceContext,
                        analysisDeadline: Date().addingTimeInterval(decision.limits.maximumDurationSeconds))
                    let analyzed = try await advancedCore.analyzeSharedCache(boundedRequest)
                    await self.executionScheduler.release()
                    return analyzed
                } catch {
                    await self.executionScheduler.release()
                    throw error
                }
            }
            try Task.checkCancellation()
            if let evidenceRepository, let payload = try? JSONEncoder().encode(report) {
                try await evidenceRepository.save(.init(domain: .dyldSharedCache, contentSHA256: digest,
                    analyzerVersion: report.analyzerVersion, schemaVersion: report.schemaVersion,
                    capabilities: [.dyldSharedCache], analyzedAt: analysisStartedAt,
                    expiresAt: .distantFuture, payload: payload, freshnessMode: .identityValidated,
                    scanSessionID: request.evidenceContext?.scanSession?.identifier,
                    scanSessionStartedAt: request.evidenceContext?.scanSession?.startedAt,
                    targetIdentity: request.evidenceContext?.targetIdentity ?? request.inputID,
                    evidenceSource: request.evidenceContext?.source ?? BinaryIntelligenceConsumer.dyldCacheScanner.rawValue))
            }
            await dyldIdentityGate.release(identityKey)
            return Self.rebind(report, inputID: request.inputID)
        } catch {
            await dyldIdentityGate.release(identityKey)
            throw error
        }
    }

    private static func rebind(_ report: DyldSharedCacheEvidenceReport, inputID: String) -> DyldSharedCacheEvidenceReport {
        DyldSharedCacheEvidenceReport(schemaVersion: report.schemaVersion, inputID: inputID,
            byteCount: report.byteCount, magic: report.magic, uuid: report.uuid, mappingCount: report.mappingCount,
            imageCount: report.imageCount, mappings: report.mappings, diagnostics: report.diagnostics,
            analyzerVersion: report.analyzerVersion, confidence: report.confidence)
    }

    func decodeSubcacheEntries(_ data: Data, profile: CoreDyldSubcacheLayoutProfile) throws -> [CoreDyldSubcacheEntryEvidence] {
        guard let advancedCore else { throw BinaryIntelligenceError.unavailableCapability(.dyldSharedCache) }
        return try advancedCore.decodeSubcacheEntries(data, profile: profile)
    }
    func decodeSlideInfo(_ data: Data, fileOffset: UInt64, fileSize: UInt64) throws -> CoreDyldSlideInfoEvidence {
        guard let advancedCore else { throw BinaryIntelligenceError.unavailableCapability(.dyldSharedCache) }
        return try advancedCore.decodeSlideInfo(data, fileOffset: fileOffset, fileSize: fileSize)
    }
    func resolveArm64ePage(_ info: CoreDyldSlideInfoEvidence, pageIndex: Int, pageVMAddress: UInt64, pageBytes: Data, maximumHops: Int?) throws -> [CoreDyldSlidePointerEvidence] {
        guard let advancedCore else { throw BinaryIntelligenceError.unavailableCapability(.dyldSharedCache) }
        return try advancedCore.resolveArm64ePage(info, pageIndex: pageIndex, pageVMAddress: pageVMAddress, pageBytes: pageBytes, maximumHops: maximumHops)
    }
    func decodeCacheMember(_ data: Data, expectedUUID: UUID, fileName: String, kind: CoreDyldCacheMemberEvidence.Kind) throws -> CoreDyldCacheMemberEvidence {
        guard let advancedCore else { throw BinaryIntelligenceError.unavailableCapability(.dyldSharedCache) }
        return try advancedCore.decodeCacheMember(data, expectedUUID: expectedUUID, fileName: fileName, kind: kind)
    }
    func auditSubcacheSet(main: CoreDyldCacheMemberEvidence, entries: [CoreDyldSubcacheEntryEvidence], members: [CoreDyldCacheMemberEvidence], symbolFileUUID: UUID?) -> CoreDyldSubcacheSetAuditEvidence {
        guard let advancedCore else { return CoreDyldSubcacheSetAuditEvidence(mainCacheUUID: main.uuid, expectedSubcacheCount: entries.count, matchedSubcacheCount: 0, missingSuffixes: entries.map(\.fileSuffix), unexpectedMembers: [], duplicateUUIDs: [], symbolFileMatched: false, mappingCount: 0, overlappingMappingRanges: []) }
        return advancedCore.auditSubcacheSet(main: main, entries: entries, members: members, symbolFileUUID: symbolFileUUID)
    }
    func verifyPointerOwnership(slotVMAddress: UInt64, rawValue: UInt64, targetVMAddress: UInt64?, expectedSourceMemberUUID: UUID, members: [CoreDyldCacheMemberEvidence], memberData: [UUID: Data], expectedMemberSHA256: [UUID: String]) -> CoreDyldPointerOwnershipEvidence {
        guard let advancedCore else { return CoreDyldPointerOwnershipEvidence(slotVMAddress: slotVMAddress, targetVMAddress: targetVMAddress, status: .unresolved, sourceOwner: nil, targetOwner: nil, diagnostics: ["dyld Shared Cache advanced capability unavailable"]) }
        return advancedCore.verifyPointerOwnership(slotVMAddress: slotVMAddress, rawValue: rawValue, targetVMAddress: targetVMAddress, expectedSourceMemberUUID: expectedSourceMemberUUID, members: members, memberData: memberData, expectedMemberSHA256: expectedMemberSHA256)
    }

    public func execute(_ request: BinaryAnalysisRequest, for consumer: BinaryIntelligenceConsumer,
                        mode: BinaryIntelligenceExecutionMode) async throws -> BinaryIntelligenceDelivery {
        guard !request.requestedCapabilities.contains(.dyldSharedCache) else {
            throw BinaryIntelligenceError.policyRejected("dyld Shared Cache 必须通过 analyzeSharedCache typed 请求接口执行。")
        }
        let digest = SHA256Hasher.hash(request.data)
        if let expected = request.expectedSHA256, expected != digest {
            throw BinaryIntelligenceError.integrityMismatch(expected: expected, actual: digest)
        }
        if let session = request.evidenceContext?.scanSession { try await evidenceRepository?.registerScanSession(session) }
        if evidenceRepository == nil {
            let key = "macho|\(digest)|\(request.requestedCapabilities.map(\.rawValue).sorted().joined(separator: ","))|\(analyzerVersion)|\(mode.rawValue)"
            let canonical = try await coalescer.value(for: key) {
                try await self.analyzeWithCoverage(request, digest: digest, mode: mode, consumer: consumer)
            }
            return BinaryIntelligenceDelivery(consumer: consumer, report: Self.rebind(canonical, request: request, digest: digest))
        }
        let identityKey = "macho|\(digest)|\(analyzerVersion)"
        await identityGate.acquire(identityKey)
        do {
            try Task.checkCancellation()
            let key = "macho|\(digest)|\(request.requestedCapabilities.map(\.rawValue).sorted().joined(separator: ","))|\(analyzerVersion)|\(mode.rawValue)"
            let canonical = try await coalescer.value(for: key) {
                try await self.analyzeWithCoverage(request, digest: digest, mode: mode, consumer: consumer)
            }
            await identityGate.release(identityKey)
            return BinaryIntelligenceDelivery(consumer: consumer, report: Self.rebind(canonical, request: request, digest: digest))
        } catch {
            await identityGate.release(identityKey)
            throw error
        }
    }

    private func analyzeWithCoverage(_ request: BinaryAnalysisRequest, digest: String,
                                     mode: BinaryIntelligenceExecutionMode,
                                     consumer: BinaryIntelligenceConsumer) async throws -> BinaryEvidenceReport {
        let objectiveCCapabilities: Set<BinaryAnalysisCapability> = [.objectiveCSections, .objectiveCMetadata]
        let requestedMachO = request.requestedCapabilities.subtracting(objectiveCCapabilities)
        let requestedObjectiveC = request.requestedCapabilities.intersection(objectiveCCapabilities)
        var cachedCoverage = Set<BinaryAnalysisCapability>()
        var cachedReport: BinaryEvidenceReport?

        if mode == .readThrough, let evidenceRepository {
            let now = Date()
            var domainCandidates: [(BinaryIntelligenceEvidenceRecord, BinaryEvidenceReport)] = []
            if !requestedMachO.isEmpty {
                let records = try await evidenceRepository.findAllCoverage(domain: .machO, contentSHA256: digest,
                    analyzerVersion: analyzerVersion, schemaVersion: BinaryEvidenceReport.currentSchemaVersion, now: now)
                for record in records {
                    if let decoded = try? JSONDecoder().decode(BinaryEvidenceReport.self, from: record.payload) {
                        domainCandidates.append((record, Self.restrict(decoded, to: record.capabilities)))
                    }
                }
            }
            if !requestedObjectiveC.isEmpty {
                let records = try await evidenceRepository.findAllCoverage(domain: .objectiveCRuntime, contentSHA256: digest,
                    analyzerVersion: analyzerVersion, schemaVersion: BinaryEvidenceReport.currentSchemaVersion, now: now)
                for record in records {
                    if let decoded = try? JSONDecoder().decode(BinaryEvidenceReport.self, from: record.payload) {
                        domainCandidates.append((record, Self.restrict(decoded, to: record.capabilities)))
                    }
                }
            }
            for (record, report) in domainCandidates {
                if let existing = cachedReport {
                    let union = cachedCoverage.union(record.capabilities)
                    cachedReport = Self.merge(base: existing, increment: report,
                        request: request.requesting(union), digest: digest)
                } else {
                    cachedReport = report
                }
                cachedCoverage.formUnion(record.capabilities)
            }
            if request.requestedCapabilities.isSubset(of: cachedCoverage), let cachedReport {
                return cachedReport
            }
        }

        let missing = request.requestedCapabilities.subtracting(cachedCoverage)
        let analysisStartedAt = Date()
        let decision = try analysisPolicy.evaluate(request: request, consumer: consumer, capabilities: missing, mode: mode)
        try await executionScheduler.acquire(limit: decision.limits.maximumConcurrentAnalyses, priority: request.requestPriority)
        let fresh: BinaryEvidenceReport
        do {
            try Task.checkCancellation()
            let boundedRequest = request.requesting(missing).withDeadline(Date().addingTimeInterval(decision.limits.maximumDurationSeconds))
            fresh = try await core.analyze(boundedRequest)
            await executionScheduler.release()
        } catch {
            await executionScheduler.release()
            throw error
        }
        try Task.checkCancellation()
        let merged = cachedReport.map { Self.merge(base: $0, increment: fresh, request: request, digest: digest) } ?? fresh
        guard let evidenceRepository else { return merged }

        let covered = merged.availableCapabilities.union(merged.unavailableCapabilities)
        guard !covered.isEmpty else { return merged }
        let now = analysisStartedAt
        let machOCoverage = covered.subtracting(objectiveCCapabilities)
        if !machOCoverage.isEmpty, let payload = try? JSONEncoder().encode(Self.restrict(merged, to: machOCoverage)) {
            try await evidenceRepository.save(.init(domain: .machO, contentSHA256: digest,
                analyzerVersion: merged.analyzerVersion, schemaVersion: merged.schemaVersion, capabilities: machOCoverage,
                analyzedAt: now, expiresAt: .distantFuture, payload: payload,
                freshnessMode: .identityValidated,
                scanSessionID: request.evidenceContext?.scanSession?.identifier,
                scanSessionStartedAt: request.evidenceContext?.scanSession?.startedAt,
                targetIdentity: request.evidenceContext?.targetIdentity ?? request.inputID,
                evidenceSource: request.evidenceContext?.source ?? "binaryIntelligenceConsumer"))
        }
        let objectiveCCoverage = covered.intersection(objectiveCCapabilities)
        if !objectiveCCoverage.isEmpty, let payload = try? JSONEncoder().encode(Self.restrict(merged, to: objectiveCCoverage)) {
            try await evidenceRepository.save(.init(domain: .objectiveCRuntime, contentSHA256: digest,
                analyzerVersion: merged.analyzerVersion, schemaVersion: merged.schemaVersion, capabilities: objectiveCCoverage,
                analyzedAt: now, expiresAt: .distantFuture, payload: payload,
                freshnessMode: .identityValidated,
                scanSessionID: request.evidenceContext?.scanSession?.identifier,
                scanSessionStartedAt: request.evidenceContext?.scanSession?.startedAt,
                targetIdentity: request.evidenceContext?.targetIdentity ?? request.inputID,
                evidenceSource: request.evidenceContext?.source ?? "binaryIntelligenceConsumer"))
        }
        return merged
    }

    private static func restrict(_ report: BinaryEvidenceReport,
                                 to capabilities: Set<BinaryAnalysisCapability>) -> BinaryEvidenceReport {
        let hasObjectiveCSections = capabilities.contains(.objectiveCSections)
        let hasObjectiveCMetadata = capabilities.contains(.objectiveCMetadata)
        let linkEditCapabilities: Set<BinaryAnalysisCapability> = [.linkEdit, .symbolTable, .exports, .binds, .chainedFixups]
        let hasLinkEdit = !capabilities.intersection(linkEditCapabilities).isEmpty
        let slices = report.slices.map { slice in
            let objectiveC = hasObjectiveCSections ? slice.objectiveC : ObjectiveCSectionEvidence(
                architecture: slice.architecture, sectionIdentities: [], recognizedObjectiveCSections: [],
                hasObjectiveCSectionEvidence: false, confidence: .unavailable)
            return BinarySliceEvidence(architecture: slice.architecture, cpuType: slice.cpuType,
                cpuSubtype: slice.cpuSubtype, fileType: slice.fileType, is64Bit: slice.is64Bit,
                uuid: slice.uuid, installName: slice.installName, dylibTimestamp: slice.dylibTimestamp,
                dylibCurrentVersion: slice.dylibCurrentVersion, dylibCompatibilityVersion: slice.dylibCompatibilityVersion,
                sourceVersion: slice.sourceVersion, platform: slice.platform, minimumOS: slice.minimumOS,
                dependencies: slice.dependencies, runpaths: slice.runpaths, sections: slice.sections,
                objectiveC: objectiveC, hasExportsTrie: slice.hasExportsTrie, hasChainedFixups: slice.hasChainedFixups,
                objectiveCMetadata: hasObjectiveCMetadata ? slice.objectiveCMetadata : nil,
                linkEdit: hasLinkEdit ? slice.linkEdit : nil)
        }
        return BinaryEvidenceReport(schemaVersion: report.schemaVersion, inputID: report.inputID,
            relativePath: report.relativePath, byteCount: report.byteCount, contentSHA256: report.contentSHA256,
            origin: report.origin, confidence: report.confidence, sliceCount: report.sliceCount,
            architectures: report.architectures, isUniversal: report.isUniversal, slices: slices,
            diagnostics: report.diagnostics, analyzerVersion: report.analyzerVersion,
            availableCapabilities: report.availableCapabilities.intersection(capabilities),
            unavailableCapabilities: report.unavailableCapabilities.intersection(capabilities))
    }

    private static func rebind(_ report: BinaryEvidenceReport, request: BinaryAnalysisRequest, digest: String) -> BinaryEvidenceReport {
        BinaryEvidenceReport(schemaVersion: report.schemaVersion, inputID: request.inputID, relativePath: request.relativePath,
            byteCount: UInt64(request.data.count), contentSHA256: digest, origin: report.origin, confidence: report.confidence,
            sliceCount: report.sliceCount, architectures: report.architectures, isUniversal: report.isUniversal,
            slices: report.slices, diagnostics: report.diagnostics, analyzerVersion: report.analyzerVersion,
            availableCapabilities: report.availableCapabilities, unavailableCapabilities: report.unavailableCapabilities)
    }

    private static func merge(base: BinaryEvidenceReport, increment: BinaryEvidenceReport,
                              request: BinaryAnalysisRequest, digest: String) -> BinaryEvidenceReport {
        let objectiveCCapabilities: Set<BinaryAnalysisCapability> = [.objectiveCSections, .objectiveCMetadata]
        let linkEditCapabilities: Set<BinaryAnalysisCapability> = [.linkEdit, .symbolTable, .exports, .binds, .chainedFixups]
        let newObjC = !request.requestedCapabilities.intersection(objectiveCCapabilities).subtracting(base.availableCapabilities.union(base.unavailableCapabilities)).isEmpty
        let newLinkEdit = !request.requestedCapabilities.intersection(linkEditCapabilities).subtracting(base.availableCapabilities.union(base.unavailableCapabilities)).isEmpty
        let incrementByArchitecture = Dictionary(uniqueKeysWithValues: increment.slices.map { ($0.architecture, $0) })
        let slices = base.slices.map { old -> BinarySliceEvidence in
            guard let new = incrementByArchitecture[old.architecture] else { return old }
            return BinarySliceEvidence(architecture: old.architecture, cpuType: old.cpuType, cpuSubtype: old.cpuSubtype,
                fileType: old.fileType, is64Bit: old.is64Bit, uuid: old.uuid, installName: old.installName,
                dylibTimestamp: old.dylibTimestamp, dylibCurrentVersion: old.dylibCurrentVersion,
                dylibCompatibilityVersion: old.dylibCompatibilityVersion, sourceVersion: old.sourceVersion,
                platform: old.platform, minimumOS: old.minimumOS, dependencies: old.dependencies, runpaths: old.runpaths,
                sections: old.sections, objectiveC: newObjC ? new.objectiveC : old.objectiveC,
                hasExportsTrie: old.hasExportsTrie, hasChainedFixups: old.hasChainedFixups,
                objectiveCMetadata: newObjC && request.requestedCapabilities.contains(.objectiveCMetadata) ? new.objectiveCMetadata : old.objectiveCMetadata,
                linkEdit: newLinkEdit ? (new.linkEdit ?? old.linkEdit) : old.linkEdit)
        }
        let available = base.availableCapabilities.union(increment.availableCapabilities)
        let unavailable = base.unavailableCapabilities.union(increment.unavailableCapabilities).subtracting(available)
        return BinaryEvidenceReport(schemaVersion: increment.schemaVersion, inputID: request.inputID,
            relativePath: request.relativePath, byteCount: UInt64(request.data.count), contentSHA256: digest,
            origin: increment.origin, confidence: increment.confidence, sliceCount: base.sliceCount,
            architectures: base.architectures, isUniversal: base.isUniversal, slices: slices,
            diagnostics: Array(NSOrderedSet(array: base.diagnostics + increment.diagnostics)) as? [String] ?? (base.diagnostics + increment.diagnostics),
            analyzerVersion: increment.analyzerVersion, availableCapabilities: available, unavailableCapabilities: unavailable)
    }

    /// Default provider operation is the E1 intake path.
    public func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await execute(request, for: .e1InputProcessing, mode: .readThrough).report
    }
}

/// E1 consumes shared binary facts; package classification remains E1 policy.
public struct E1InputBinaryEvidenceUseCase: Sendable {
    private let coordinator: BinaryIntelligenceRequestCoordinator
    public init(core: any BinaryIntelligencePort) { self.coordinator = .init(core: core) }
    public init(coordinator: BinaryIntelligenceRequestCoordinator) { self.coordinator = coordinator }
    public func execute(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await coordinator.execute(request, for: .e1InputProcessing).report
    }
    /// Unrestricted read access to every valid BIC technical-evidence partition for this content identity.
    public func readAllEvidence(contentSHA256: String, now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        try await coordinator.readAllEvidence(contentSHA256: contentSHA256, for: .e1InputProcessing, now: now)
    }
    /// dyld Shared Cache is a separate typed BIC request, but uses this business domain's execution identity.
    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode = .readThrough) async throws -> DyldSharedCacheEvidenceReport {
        try await coordinator.analyzeSharedCache(request, for: .e1InputProcessing, mode: mode)
    }
}

/// Interface-only BIC connection. No conversion policy, profile, adapter, or converter is implemented here.
public struct E2ConversionBinaryEvidenceUseCase: Sendable {
    private let coordinator: BinaryIntelligenceRequestCoordinator
    public init(core: any BinaryIntelligencePort) { self.coordinator = .init(core: core) }
    public init(coordinator: BinaryIntelligenceRequestCoordinator) { self.coordinator = coordinator }
    public func execute(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await coordinator.execute(request, for: .e2DEBConversion).report
    }
    /// Unrestricted read access to every valid BIC technical-evidence partition for this content identity.
    public func readAllEvidence(contentSHA256: String, now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        try await coordinator.readAllEvidence(contentSHA256: contentSHA256, for: .e2DEBConversion, now: now)
    }
    /// dyld Shared Cache is a separate typed BIC request, but uses this business domain's execution identity.
    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode = .readThrough) async throws -> DyldSharedCacheEvidenceReport {
        try await coordinator.analyzeSharedCache(request, for: .e2DEBConversion, mode: mode)
    }
}

/// Interface-only BIC connection. Plugin identity and admission remain future E3 business responsibilities.
public struct E3PluginBinaryEvidenceUseCase: Sendable {
    private let coordinator: BinaryIntelligenceRequestCoordinator
    public init(core: any BinaryIntelligencePort) { self.coordinator = .init(core: core) }
    public init(coordinator: BinaryIntelligenceRequestCoordinator) { self.coordinator = coordinator }
    public func execute(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await coordinator.execute(request, for: .e3PluginAnalysis).report
    }
    /// Unrestricted read access to every valid BIC technical-evidence partition for this content identity.
    public func readAllEvidence(contentSHA256: String, now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        try await coordinator.readAllEvidence(contentSHA256: contentSHA256, for: .e3PluginAnalysis, now: now)
    }
    /// dyld Shared Cache is a separate typed BIC request, but uses this business domain's execution identity.
    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode = .readThrough) async throws -> DyldSharedCacheEvidenceReport {
        try await coordinator.analyzeSharedCache(request, for: .e3PluginAnalysis, mode: mode)
    }
}

/// Interface-only BIC connection. APP inventory and target selection remain future E4 business responsibilities.
public struct E4ApplicationBinaryEvidenceUseCase: Sendable {
    private let coordinator: BinaryIntelligenceRequestCoordinator
    public init(core: any BinaryIntelligencePort) { self.coordinator = .init(core: core) }
    public init(coordinator: BinaryIntelligenceRequestCoordinator) { self.coordinator = coordinator }
    public func execute(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await coordinator.execute(request, for: .e4ApplicationAnalysis).report
    }
    /// Unrestricted read access to every valid BIC technical-evidence partition for this content identity.
    public func readAllEvidence(contentSHA256: String, now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        try await coordinator.readAllEvidence(contentSHA256: contentSHA256, for: .e4ApplicationAnalysis, now: now)
    }
    /// dyld Shared Cache is a separate typed BIC request, but uses this business domain's execution identity.
    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode = .readThrough) async throws -> DyldSharedCacheEvidenceReport {
        try await coordinator.analyzeSharedCache(request, for: .e4ApplicationAnalysis, mode: mode)
    }
}

/// Interface-only BIC connection. Plist reuse/synthesis, policy generation, and deployment remain future E5 business responsibilities.
public struct E5PlistConfigurationBinaryEvidenceUseCase: Sendable {
    private let coordinator: BinaryIntelligenceRequestCoordinator
    public init(core: any BinaryIntelligencePort) { self.coordinator = .init(core: core) }
    public init(coordinator: BinaryIntelligenceRequestCoordinator) { self.coordinator = coordinator }
    public func execute(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await coordinator.execute(request, for: .e5PlistConfiguration).report
    }
    /// Unrestricted read access to every valid BIC technical-evidence partition for this content identity.
    public func readAllEvidence(contentSHA256: String, now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        try await coordinator.readAllEvidence(contentSHA256: contentSHA256, for: .e5PlistConfiguration, now: now)
    }
    /// dyld Shared Cache is a separate typed BIC request, but uses this business domain's execution identity.
    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode = .readThrough) async throws -> DyldSharedCacheEvidenceReport {
        try await coordinator.analyzeSharedCache(request, for: .e5PlistConfiguration, mode: mode)
    }
}

/// Interface-only BIC connection for E6. Installation authorization and filesystem mutation remain E6/E7 policy.
public struct E6ManagedInstallationBinaryEvidenceUseCase: Sendable {
    private let coordinator: BinaryIntelligenceRequestCoordinator
    public init(coordinator: BinaryIntelligenceRequestCoordinator) { self.coordinator = coordinator }
    public func execute(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await coordinator.execute(request, for: .e6ManagedInstallation).report
    }
    /// Unrestricted read access to every valid BIC technical-evidence partition for this content identity.
    public func readAllEvidence(contentSHA256: String, now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        try await coordinator.readAllEvidence(contentSHA256: contentSHA256, for: .e6ManagedInstallation, now: now)
    }
    /// dyld Shared Cache is a separate typed BIC request, but uses this business domain's execution identity.
    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode = .readThrough) async throws -> DyldSharedCacheEvidenceReport {
        try await coordinator.analyzeSharedCache(request, for: .e6ManagedInstallation, mode: mode)
    }
}

/// Interface-only BIC connection for E7. Environment admission remains E7 policy.
public struct E7EnvironmentBinaryEvidenceUseCase: Sendable {
    private let coordinator: BinaryIntelligenceRequestCoordinator
    public init(coordinator: BinaryIntelligenceRequestCoordinator) { self.coordinator = coordinator }
    public func execute(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await coordinator.execute(request, for: .e7EnvironmentAnalysis).report
    }
    /// Unrestricted read access to every valid BIC technical-evidence partition for this content identity.
    public func readAllEvidence(contentSHA256: String, now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        try await coordinator.readAllEvidence(contentSHA256: contentSHA256, for: .e7EnvironmentAnalysis, now: now)
    }
    /// dyld Shared Cache is a separate typed BIC request, but uses this business domain's execution identity.
    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode = .readThrough) async throws -> DyldSharedCacheEvidenceReport {
        try await coordinator.analyzeSharedCache(request, for: .e7EnvironmentAnalysis, mode: mode)
    }
}

/// Interface-only BIC connection for E8. Inventory, receipts and user switches remain E8-owned data.
public struct E8InventoryBinaryEvidenceUseCase: Sendable {
    private let coordinator: BinaryIntelligenceRequestCoordinator
    public init(coordinator: BinaryIntelligenceRequestCoordinator) { self.coordinator = coordinator }
    public func execute(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await coordinator.execute(request, for: .e8InventoryManagement).report
    }
    /// Unrestricted read access to every valid BIC technical-evidence partition for this content identity.
    public func readAllEvidence(contentSHA256: String, now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        try await coordinator.readAllEvidence(contentSHA256: contentSHA256, for: .e8InventoryManagement, now: now)
    }
    /// dyld Shared Cache is a separate typed BIC request, but uses this business domain's execution identity.
    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode = .readThrough) async throws -> DyldSharedCacheEvidenceReport {
        try await coordinator.analyzeSharedCache(request, for: .e8InventoryManagement, mode: mode)
    }
}

/// Interface-only BIC connection for E9. Repository identity, trust and catalog policy remain E9-owned.
public struct E9RepositoryBinaryEvidenceUseCase: Sendable {
    private let coordinator: BinaryIntelligenceRequestCoordinator
    public init(coordinator: BinaryIntelligenceRequestCoordinator) { self.coordinator = coordinator }
    public func execute(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        try await coordinator.execute(request, for: .e9RepositoryManagement).report
    }
    /// Unrestricted read access to every valid BIC technical-evidence partition for this content identity.
    public func readAllEvidence(contentSHA256: String, now: Date = Date()) async throws -> [BinaryIntelligenceEvidenceRecord] {
        try await coordinator.readAllEvidence(contentSHA256: contentSHA256, for: .e9RepositoryManagement, now: now)
    }
    /// dyld Shared Cache is a separate typed BIC request, but uses this business domain's execution identity.
    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest,
                                   mode: BinaryIntelligenceExecutionMode = .readThrough) async throws -> DyldSharedCacheEvidenceReport {
        try await coordinator.analyzeSharedCache(request, for: .e9RepositoryManagement, mode: mode)
    }
}
