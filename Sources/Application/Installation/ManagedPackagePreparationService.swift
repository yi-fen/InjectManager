import Foundation

private enum ManagedPackageStagedPathSafety {
    static func resolve(_ relativePath: String, under root: URL, requireDirectory: Bool = false) throws -> URL {
        guard GeneratedPlistRegistryService.safeRelativePath(relativePath) else {
            throw ManagedPackagePreparationError.unsafePath(relativePath)
        }
        let base = root.standardizedFileURL
        guard let rootValues = try? base.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
              rootValues.isDirectory == true, rootValues.isSymbolicLink != true else {
            throw ManagedPackagePreparationError.unsafePath(base.path)
        }
        var current = base
        let parts = relativePath.split(separator: "/").map(String.init)
        for (index, part) in parts.enumerated() {
            current.appendPathComponent(part)
            guard let values = try? current.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]),
                  values.isSymbolicLink != true else { throw ManagedPackagePreparationError.unsafePath(current.path) }
            let isLast = index == parts.count - 1
            if !isLast && values.isDirectory != true { throw ManagedPackagePreparationError.unsafePath(current.path) }
            if isLast {
                if requireDirectory && values.isDirectory != true { throw ManagedPackagePreparationError.unsafePath(current.path) }
                if !requireDirectory && values.isRegularFile != true { throw ManagedPackagePreparationError.changedArtifact(relativePath) }
            }
        }
        let resolved = current.standardizedFileURL
        guard resolved.path.hasPrefix(base.path + "/") else { throw ManagedPackagePreparationError.unsafePath(relativePath) }
        return resolved
    }
}

public enum ManagedPackagePreparationRoute: String, Codable, Equatable, Sendable {
    case greenPath
    case nonGreenRequired
    case rejected
}

public enum PlistProvenance: String, Codable, Equatable, Sendable {
    case native
    case injectManagerGenerated
}

/// Application-layer provenance validation; persistence is delegated to the SQLite port.
public struct GeneratedPlistRegistryService: Sendable {
    private let repository: any GeneratedPlistRegistryPersisting
    private let publisher: BusinessDataRepositoryPublisherAdapter?
    private let stagingRoot: URL?
    public init(repository: any GeneratedPlistRegistryPersisting, publisher: BusinessDataRepositoryPublisherAdapter? = nil,
                stagingRoot: URL? = nil) {
        self.repository = repository; self.publisher = publisher; self.stagingRoot = stagingRoot
    }
    public func snapshot() async throws -> GeneratedPlistRegistrySnapshot { try await repository.snapshot() }

    public func republishRegisteredRecords() async throws {
        guard let publisher else { return }
        for record in try await repository.snapshot().records where !record.isStale {
            if let stagingRoot {
                do {
                    let component = try ManagedPackageStagedPathSafety.resolve(record.componentRelativePath, under: stagingRoot)
                    let plist = try ManagedPackageStagedPathSafety.resolve(record.plistRelativePath, under: stagingRoot)
                    let componentDigest = try SHA256Digest.fileHex(at: component).digest
                    let plistDigest = try SHA256Digest.fileHex(at: plist).digest
                    guard componentDigest == record.componentSHA256, plistDigest == record.plistSHA256 else {
                        throw ManagedPackagePreparationError.changedArtifact(record.plistRelativePath)
                    }
                } catch {
                    if let freshness = repository as? any GeneratedPlistFreshnessManaging {
                        try await freshness.markStale(recordIdentifier: record.recordIdentifier,
                            reason: "注册表恢复时文件缺失、路径不安全或 SHA-256 不匹配：\(error.localizedDescription)",
                            sourceEventID: "e5-registry-recovery-\(record.recordIdentifier)")
                    }
                    continue
                }
            }
            let revision = UInt64(max(1, record.createdAt.timeIntervalSince1970 * 1_000_000))
            try await publisher.publish(kind: .plistGeneration, entityID: record.recordIdentifier,
                revision: revision, value: record, sourceRecordIDs: [record.analysisEvidenceIdentifier],
                correlationID: record.recordIdentifier, updatedAt: record.createdAt)
        }
    }

    /// Called only after a separate generation/commit step has produced the Plist artifact.
    public func registerExistingGeneratedPlist(stagingRoot: URL, componentURL: URL, plistURL: URL,
        componentRelativePath: String, plistRelativePath: String, targetBundleIdentifier: String,
        generatorVersion: String, analysisEvidenceIdentifier: String) async throws -> GeneratedPlistRegistryRecord {
        let target = targetBundleIdentifier.lowercased()
        guard GeneratedPlistRegistryService.validBundleIdentifier(target), !generatorVersion.isEmpty, !analysisEvidenceIdentifier.isEmpty,
              Self.safeRelativePath(componentRelativePath), Self.safeRelativePath(plistRelativePath) else {
            throw ManagedPackagePreparationError.invalidGeneratedProvenance
        }
        let expectedComponentURL = try ManagedPackageStagedPathSafety.resolve(componentRelativePath, under: stagingRoot)
        let expectedPlistURL = try ManagedPackageStagedPathSafety.resolve(plistRelativePath, under: stagingRoot)
        guard componentURL.standardizedFileURL == expectedComponentURL, plistURL.standardizedFileURL == expectedPlistURL else {
            throw ManagedPackagePreparationError.invalidGeneratedProvenance
        }
        let componentPrefix = try Data(contentsOf: componentURL, options: [.mappedIfSafe]).prefix(4)
        guard BinaryFileMagic.isMachO(Data(componentPrefix)) else { throw ManagedPackagePreparationError.invalidGeneratedProvenance }
        let componentDigest = try SHA256Digest.fileHex(at: componentURL).digest
        let originalPlistData = try Data(contentsOf: plistURL)
        guard originalPlistData.count <= 4 * 1024 * 1024,
              var root = try? PropertyListSerialization.propertyList(from: originalPlistData, options: [], format: nil) as? [String: Any],
              let filter = root["Filter"] as? [String: Any],
              let bundles = filter["Bundles"] as? [String], bundles.map({ $0.lowercased() }).contains(target) else {
            throw ManagedPackagePreparationError.generatedPlistTargetMismatch
        }
        // Provenance is embedded in the artifact itself; the SQLite registry is only an audit index.
        root["InjectManagerGenerated"] = true
        root["InjectManagerGeneratorVersion"] = generatorVersion
        let markedData = try PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)
        try markedData.write(to: plistURL, options: .atomic)
        let plistDigest = try SHA256Digest.fileHex(at: plistURL).digest
        let existingSnapshot = try await repository.snapshot()
        if let existing = existingSnapshot.records.first(where: { $0.componentSHA256 == componentDigest && $0.targetBundleIdentifier == target }) {
            guard existing.componentRelativePath == componentRelativePath, existing.plistRelativePath == plistRelativePath,
                  existing.plistSHA256 == plistDigest, existing.generatorVersion == generatorVersion,
                  existing.analysisEvidenceIdentifier == analysisEvidenceIdentifier,
                  existing.manifestSchemaVersion == 1, existing.schemaVersion == 1 else {
                throw ManagedPackagePreparationError.generatedRegistryConflict
            }
            if let freshness = repository as? any GeneratedPlistFreshnessManaging {
                try await freshness.markValidated(recordIdentifier: existing.recordIdentifier)
            }
            if let publisher {
                let validatedExisting = GeneratedPlistRegistryRecord(schemaVersion: existing.schemaVersion,
                    recordIdentifier: existing.recordIdentifier, componentRelativePath: existing.componentRelativePath,
                    componentSHA256: existing.componentSHA256, plistRelativePath: existing.plistRelativePath,
                    plistSHA256: existing.plistSHA256, targetBundleIdentifier: existing.targetBundleIdentifier,
                    generatorVersion: existing.generatorVersion, analysisEvidenceIdentifier: existing.analysisEvidenceIdentifier,
                    manifestSchemaVersion: existing.manifestSchemaVersion, createdAt: existing.createdAt, isStale: false)
                let revision = UInt64(max(1, Date().timeIntervalSince1970 * 1_000_000))
                try await publisher.publish(kind: .plistGeneration, entityID: existing.recordIdentifier,
                    revision: revision, value: validatedExisting, sourceRecordIDs: [existing.analysisEvidenceIdentifier],
                    correlationID: existing.recordIdentifier)
            }
            return existing
        }
        let record = GeneratedPlistRegistryRecord(componentRelativePath: componentRelativePath,
            componentSHA256: componentDigest, plistRelativePath: plistRelativePath, plistSHA256: plistDigest,
            targetBundleIdentifier: target, generatorVersion: generatorVersion,
            analysisEvidenceIdentifier: analysisEvidenceIdentifier)
        do { try await repository.insert(record) }
        catch GeneratedPlistRegistryError.conflictingRecord { throw ManagedPackagePreparationError.generatedRegistryConflict }
        if let freshness = repository as? any GeneratedPlistFreshnessManaging {
            try await freshness.markValidated(recordIdentifier: record.recordIdentifier)
        }
        if let publisher {
            let revision = UInt64(max(1, Date().timeIntervalSince1970 * 1_000_000))
            try await publisher.publish(kind: .plistGeneration, entityID: record.recordIdentifier,
                revision: revision, value: record, sourceRecordIDs: [record.analysisEvidenceIdentifier],
                correlationID: record.recordIdentifier)
        }
        return record
    }

    fileprivate static func validBundleIdentifier(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count >= 2 && parts.allSatisfy { part in
            guard let first = part.first else { return false }
            return first.isLetter && part.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
        }
    }
    fileprivate static func safeRelativePath(_ value: String) -> Bool {
        !value.isEmpty && !value.hasPrefix("/") && !value.contains("\\") && !value.contains("//") &&
        value.split(separator: "/", omittingEmptySubsequences: false).allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

}

public struct PreparedManagedPackageInstall: Sendable {
    public let route: ManagedPackagePreparationRoute
    public let plistProvenance: PlistProvenance
    public let manifest: ManagedPackageManifest
    public let record: ManagedPackageRecord
    public let plan: E6DeploymentPlan
    public let targetBundleIdentifier: String
    public let diagnostics: [String]
}

public struct ManagedPackagePreparationOutcome: Sendable {
    public let route: ManagedPackagePreparationRoute
    public let preparedInstall: PreparedManagedPackageInstall?
    public let diagnostics: [String]
}

public enum ManagedPackagePreparationError: Error, LocalizedError, Equatable {
    case unsupportedInput, notPlugin, invalidTarget, missingComponents, ambiguousPairing(String)
    case unsafePath(String), changedArtifact(String), destinationCollision(String)
    case invalidGeneratedProvenance, generatedPlistTargetMismatch, generatedRegistryConflict
    case analysisIntakeMismatch, unsupportedPayload(String), invalidBinaryIdentity(String)
    case userConfirmationRequired
    public var errorDescription: String? {
        switch self {
        case .unsupportedInput: return "当前输入形态尚未接入 Managed Package 安装准备。"
        case .notPlugin: return "输入未被 E1 明确识别为纯插件内容，不能进入 Managed Package。"
        case .invalidTarget: return "绿色通道需要有效的目标 APP Bundle ID。"
        case .missingComponents: return "未找到可配对的 Dylib 与 Filter Plist。"
        case .ambiguousPairing(let path): return "Dylib 与 Filter Plist 配对存在歧义：\(path)"
        case .unsafePath(let path): return "组件路径不安全：\(path)"
        case .changedArtifact(let path): return "暂存组件已变化或不可读取：\(path)"
        case .destinationCollision(let path): return "多个组件部署后文件名冲突：\(path)"
        case .invalidGeneratedProvenance: return "生成 Plist 注册记录缺少有效生成器或分析来源。"
        case .generatedPlistTargetMismatch: return "生成 Plist 未明确包含指定目标 APP。"
        case .generatedRegistryConflict: return "同一组件和目标 APP 已存在冲突的生成 Plist 记录。"
        case .analysisIntakeMismatch: return "E1 分析证据不属于当前输入批次、InstallJob 或输入清单。"
        case .unsupportedPayload(let path): return "Green Path 不支持未纳管载荷或特殊文件：\(path)"
        case .invalidBinaryIdentity(let path): return "Dylib 未通过 BIC Mach-O 身份级验证：\(path)"
        case .userConfirmationRequired: return "必须由用户明确确认后才能执行 Managed Package 安装。"
        }
    }
}

/// Build38-derived single Green Path preparation. Plist provenance is metadata only;
/// registry availability never determines installation admission.
public struct ManagedPackagePreparationService: Sendable {
    private let generatedRegistry: GeneratedPlistRegistryService
    private let e1SharedDataReader: BusinessDataDomainReader?
    public init(generatedRegistry: GeneratedPlistRegistryService,
                e1SharedDataReader: BusinessDataDomainReader? = nil) {
        self.generatedRegistry = generatedRegistry
        self.e1SharedDataReader = e1SharedDataReader
    }

    /// E6 consumes the immutable E1 publication, not a caller-supplied re-analysis.
    /// The local intake manifest remains the byte-identity anchor for this handoff.
    private func readPublishedE1Analysis(for intake: E1InputIntakeResult) async throws -> E1PackageAnalysisResult? {
        guard let reader = e1SharedDataReader else { return nil }
        guard let digest = intake.manifest.evidenceDigest else { throw ManagedPackagePreparationError.analysisIntakeMismatch }
        let rows = try await reader.read(SharedBusinessDataQuery(requester: .e6InstallationDeployment,
            owner: .e1InputProcessing, kind: .inputAnalysis, entityID: intake.manifest.batchIdentifier, limit: 1))
        guard let row = rows.first,
              row.provenance.correlationID == intake.manifest.batchIdentifier,
              let value = try? JSONDecoder.businessDataDecoder.decode(E1PackageAnalysisResult.self, from: row.payload),
              value.batchIdentifier == intake.manifest.batchIdentifier,
              value.installJobIdentifier == intake.manifest.installJobIdentifier,
              value.inputManifestDigest?.caseInsensitiveCompare(digest) == .orderedSame else {
            throw ManagedPackagePreparationError.analysisIntakeMismatch
        }
        return value
    }

    public func prepare(intake: E1InputIntakeResult, analysis: E1PackageAnalysisResult,
                        injectionDirectory: URL) async throws -> ManagedPackagePreparationOutcome {
        guard intake.manifest.hasValidEvidenceDigest(),
              analysis.batchIdentifier == intake.manifest.batchIdentifier,
              analysis.installJobIdentifier == intake.manifest.installJobIdentifier,
              analysis.installJobIdentifier == intake.job.id.rawValue,
              analysis.inputManifestDigest == intake.manifest.evidenceDigest,
              Set(analysis.inputs.map(\.stagedRelativePath)) == Set(intake.manifest.files.map(\.relativePath)),
              analysis.inputs.count == intake.manifest.files.count else {
            throw ManagedPackagePreparationError.analysisIntakeMismatch
        }
        if let published = try await readPublishedE1Analysis(for: intake), published != analysis {
            throw ManagedPackagePreparationError.analysisIntakeMismatch
        }
        guard intake.manifest.repositorySourceProvenance == nil else {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["远端 DEB 来源必须先与 E1 DEBIAN/control 身份核对，并通过 E7 路由；当前 Managed Green Path 不接管 DEB 输入。"])
        }
        guard analysis.businessType == .plugin else {
            if analysis.businessType == .unknown && analysis.components.contains(where: { $0.kind == .dynamicLibrary || $0.kind == .machO }) {
                return .init(route: .nonGreenRequired, preparedInstall: nil,
                    diagnostics: ["E1 仅发现二进制候选，尚未确认插件业务身份；单独 Dylib 不能自动准入 Managed，必须进入 E3/E4 深度分析与人工决策。"])
            }
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["E1 业务类型为 \(analysis.businessType.rawValue)，不符合 Managed 插件准入；Mixed/Software 不自动接管。"])
        }
        guard analysis.classificationConfidence == .decisive || analysis.classificationConfidence == .corroborating else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["E1 分类置信度不足或存在冲突；E6 不重新识别 Plugin 身份，保留 E1 结论并转 Non-Green。"])
        }
        guard !analysis.inputs.isEmpty,
              analysis.inputs.allSatisfy({ [.zip, .dylib, .filterPlist, .directory, .applicationBundle, .frameworkBundle, .bundleDirectory].contains($0.kind) }),
              let rootRelative = analysis.inputs.first?.componentRootRelativePath,
              analysis.inputs.allSatisfy({ $0.componentRootRelativePath == rootRelative }) else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["输入没有统一、可验证的组件暂存根；完整 DEB/转换输出需由独立 E1/E2 载荷暂存链提供，不能猜测路径。"])
        }
        guard let targetRaw = intake.manifest.suggestedTargetBundleIdentifier,
              Self.validBundleIdentifier(targetRaw) else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["没有预选目标 APP；进入 Non-Green 后由 E4 扫描身份与 E5 决策确定目标。"])
        }
        let target = targetRaw.lowercased()
        let componentRoot = try resolveComponentRoot(rootRelative, under: intake.stagedDirectory)
        let unsupported = analysis.components.first { component in
            component.kind != .directory && component.kind != .dynamicLibrary && component.kind != .filterPlist
        }
        guard unsupported == nil else { throw ManagedPackagePreparationError.unsupportedPayload(unsupported!.relativePath) }
        let files = try makeFileFacts(analysis.components, root: componentRoot)
        let dylibs = files.filter { $0.kind == .dynamicLibrary }
        let plists = files.filter { $0.kind == .filterPlist }
        guard !dylibs.isEmpty, !plists.isEmpty else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["缺少可用 Filter Plist。进入 Non-Green 深度分析与 Plist 决策。"])
        }
        // E6 consumes E1's authoritative component grouping. It must not independently
        // rediscover Dylib/Plist pairs: that could produce a different Plugin identity than
        // the one already published by E1 to the nine-domain shared data plane.
        guard analysis.pluginGroups.count == 1,
              let e1Group = analysis.pluginGroups.first,
              e1Group.pairingStatus == .paired,
              e1Group.dylibPaths.count == 1, e1Group.plistPaths.count == 1 else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["E1 已识别的 Plugin 分组不是唯一、完整的一组；E6 保留 E1 分组并转 Non-Green，不重新配对或合并多个 Plugin。"])
        }
        func resolveE1Component(_ e1Path: String) -> FileFact? {
            let matches = files.filter { component in
                e1Path == component.relativePath || e1Path.hasSuffix("/" + component.relativePath)
            }
            return matches.count == 1 ? matches[0] : nil
        }
        guard let e1Dylib = resolveE1Component(e1Group.dylibPaths[0]),
              let e1Plist = resolveE1Component(e1Group.plistPaths[0]),
              e1Dylib.kind == .dynamicLibrary, e1Plist.kind == .filterPlist else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["E1 Plugin 分组路径无法与已验证组件清单一一对应；E6 不重新扫描配对，转 Non-Green。"])
        }
        let pairs: [(FileFact, FileFact)] = [(e1Dylib, e1Plist)]
        // A usable Plist always enters this one Green Path. Registry records are deliberately
        // not consulted here: loss or mismatch of the audit database cannot block reuse.
        for (_, plist) in pairs {
            guard plist.hasValidFilterDictionary,
                  e1Group.filterTargetIdentifiers.contains(where: { $0.caseInsensitiveCompare(target) == .orderedSame }),
                  plist.filterBundles.contains(target) else {
                return .init(route: .nonGreenRequired, preparedInstall: nil,
                    diagnostics: ["Plist 未通过最低限度 Filter 结构/目标检查；进入 Non-Green 深度分析。"])
            }
        }
        let generated = pairs.contains { pair in Self.isInjectManagerGeneratedPlist(at: pair.1.url) }
        let provenance: PlistProvenance = generated ? .injectManagerGenerated : .native
        let prepared = try makePrepared(intake: intake, root: componentRoot, pairs: pairs, target: target,
            injectionDirectory: injectionDirectory, route: .greenPath, provenance: provenance,
            diagnostics: [generated ? "Green Path：复用 InjectManager 自身生成的 Plist（来源标记识别）；不重新生成。" : "Green Path：复用插件原生/未标记 Plist；不重新生成。",
                          "E6 直接消费 E1 Plugin 分组及目标 ID；只验证源文件 SHA256 与暂存路径，不重新执行 Dylib/Plist 配对识别。未执行 Mach-O/Objective-C 深度分析."],
            sourceE1AnalysisDigest: analysis.inputManifestDigest)
        return .init(route: .greenPath, preparedInstall: prepared, diagnostics: prepared.diagnostics)
    }

    /// Prepares a locally imported complete Plugin DEB only after E1/E7 has produced a
    /// definitive conversion-failure route and the archive extractor has verified the source.
    /// Local imports deliberately do not require Repository provenance or authenticated APT metadata.
    public func prepareLocalPluginDEB(intake: E1InputIntakeResult,
        evidence: DEBInspectionEvidence, extraction: DEBPayloadExtractionResult,
        injectionDirectory: URL, conversionOutcome: DEBConversionRouteOutcome) async throws -> ManagedPackagePreparationOutcome {
        let publishedE1 = try await readPublishedE1Analysis(for: intake)
        if let publishedE1 {
            guard publishedE1.inputs.contains(where: { $0.debEvidence?.evidenceDigest == evidence.evidenceDigest }) else {
                throw ManagedPackagePreparationError.analysisIntakeMismatch
            }
        }
        let isDirectIncompletePlugin = evidence.integrity == .incompleteUsable && conversionOutcome == .notAttempted
        let isCompletePluginConversionFallback = evidence.integrity == .complete && conversionOutcome == .definitiveFailure
        guard intake.manifest.repositorySourceProvenance == nil,
              evidence.businessType == .plugin,
              isDirectIncompletePlugin || isCompletePluginConversionFallback,
              let sourceDigest = evidence.provenance.sourceSHA256,
              sourceDigest.caseInsensitiveCompare(extraction.sourceSHA256) == .orderedSame,
              evidence.evidenceDigest == evidence.calculatedEvidenceDigest else {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["本地插件 DEB 未满足来源、完整性、E1 摘要或路由条件；拒绝 Managed 接管。"])
        }
        if evidence.semanticFindings.contains(where: { $0.hasPrefix("maintainer-script:") || $0.hasPrefix("control-special-file:") || $0.hasPrefix("control-relationship:") }) {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["DEB 含 Managed 生命周期无法完整承接的 maintainer script、DPKG 专属控制文件或依赖关系；拒绝部分接管。"])
        }
        let files = extraction.components.filter { $0.kind != .directory }
        guard !files.isEmpty, files.allSatisfy({ $0.kind == .dynamicLibrary || $0.kind == .filterPlist }),
              files.contains(where: { $0.kind == .dynamicLibrary }),
              files.filter({ $0.kind == .dynamicLibrary }).allSatisfy({ $0.binaryEvidence?.sliceCount ?? 0 > 0 }) else {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["本地完整插件 DEB 载荷包含不受当前 Managed 适配器支持的文件，拒绝部分接管。"])
        }
        guard files.contains(where: { $0.kind == .filterPlist }) else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["本地完整插件 DEB 没有 Filter Plist：进入 Managed Production Path，等待 E3/E4 分析与 E5 Plist 生成/确认；当前不自动安装。"])
        }
        let parents = Set(files.map { URL(fileURLWithPath: $0.relativePath).deletingLastPathComponent().path })
        guard parents.count == 1, let parent = parents.first else {
            return .init(route: .rejected, preparedInstall: nil, diagnostics: ["本地插件 DEB 的 Dylib/Plist 不在同一部署目录，拒绝部分安装。"])
        }
        let componentRoot = parent == "." ? extraction.extractionRoot : extraction.extractionRoot.appendingPathComponent(parent, isDirectory: true)
        guard let values = try? componentRoot.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
              values.isDirectory == true, values.isSymbolicLink != true else {
            return .init(route: .rejected, preparedInstall: nil, diagnostics: ["本地插件 DEB 载荷目录不存在或不安全。"])
        }
        var payloadPathMap: [String: String] = [:]
        var flattened: [E1PayloadComponentEvidence] = []
        for component in files {
            let name = URL(fileURLWithPath: component.relativePath).lastPathComponent
            guard payloadPathMap[name] == nil else {
                return .init(route: .rejected, preparedInstall: nil,
                    diagnostics: ["本地插件 DEB 存在同名 Dylib/Plist，无法建立无歧义身份。"])
            }
            payloadPathMap[name] = component.relativePath
            flattened.append(.init(relativePath: name, kind: component.kind, byteCount: component.byteCount,
                sha256: component.sha256, binaryEvidence: component.binaryEvidence, diagnostics: component.diagnostics))
        }
        let facts = try makeFileFacts(flattened, root: componentRoot, packagePayloadPaths: payloadPathMap)
        let dylibs = facts.filter { $0.kind == .dynamicLibrary }
        let plists = facts.filter { $0.kind == .filterPlist }
        let pairs: [(FileFact, FileFact)]
        if let publishedE1 {
            guard let resolved = resolvePairsFromE1Groups(publishedE1.pluginGroups,
                sourcePaths: evidence.components.filter { $0.kind == .dynamicLibrary || $0.kind == .filterPlist }.map(\.relativePath),
                facts: facts), resolved.count == 1 else {
                return .init(route: .nonGreenRequired, preparedInstall: nil,
                    diagnostics: ["本地 DEB 的 E1 Plugin 分组不是唯一、完整且可映射的一组；E6 不重新配对，进入 Production Path。"])
            }
            pairs = resolved
        } else {
            // Compatibility-only path for isolated legacy unit adapters. The production
            // composition always injects the E1 shared-data reader and never enters here.
            do { pairs = try pair(dylibs: dylibs, plists: plists) }
            catch { return .init(route: .nonGreenRequired, preparedInstall: nil, diagnostics: ["本地插件 DEB 缺少已发布 E1 分组且旧式隔离 Adapter 配对失败：\(error.localizedDescription)"]) }
        }
        guard pairs.count == 1, let target = pairs.first?.1.filterBundles.filter(Self.validBundleIdentifier).sorted().first else {
            return .init(route: .nonGreenRequired, preparedInstall: nil, diagnostics: ["Plist 目标或插件配对尚不能唯一确定：进入 Production Path。"])
        }
        let generated = pairs.contains { Self.isInjectManagerGeneratedPlist(at: $0.1.url) }
        let routeDescription = isDirectIncompletePlugin ? "本地非完整插件 DEB：E1/E7 已确认插件身份；原始 DEB 摘要与提取载荷一致。" : "本地完整插件 DEB：E1/E7 路由已确认 E2 definitiveFailure；原始 DEB 摘要与提取载荷一致。"
        let prepared = try makePrepared(intake: intake, root: componentRoot, pairs: pairs, target: target,
            injectionDirectory: injectionDirectory, route: .greenPath,
            provenance: generated ? .injectManagerGenerated : .native,
            diagnostics: [routeDescription,
                          "仅接管可完整部署的 Dylib/Filter Plist；不执行 maintainer scripts 或 DPKG 关系语义。"],
            inputFormatOverride: isDirectIncompletePlugin ? .incompletePluginDEB : .completePluginDEBFallback,
            stableIdentityMaterial: "local-plugin-deb:\(sourceDigest.lowercased())",
            sourceE1AnalysisDigest: publishedE1?.inputManifestDigest)
        return .init(route: .greenPath, preparedInstall: prepared, diagnostics: prepared.diagnostics)
    }

    /// Prepares a repository-backed plugin DEB only after the caller has obtained a sealed
    /// E1 evidence record and extracted the payload through DEBArchiveValidator.
    /// This is not a general DEB installer: it accepts only flat, regular-file Dylib/Filter-Plist
    /// pairs that the existing Managed lifecycle can fully own and roll back.
    public func prepareRepositoryPluginDEB(intake: E1InputIntakeResult,
        repositoryPackage: RepositoryPackageRecord, evidence: DEBInspectionEvidence,
        extraction: DEBPayloadExtractionResult, injectionDirectory: URL,
        conversionOutcome: DEBConversionRouteOutcome) async throws -> ManagedPackagePreparationOutcome {
        let publishedE1 = try await readPublishedE1Analysis(for: intake)
        if let publishedE1 {
            guard publishedE1.inputs.contains(where: { $0.debEvidence?.evidenceDigest == evidence.evidenceDigest }) else {
                throw ManagedPackagePreparationError.analysisIntakeMismatch
            }
        }
        guard repositoryPackage.trust == .authenticated,
              ((evidence.integrity == .incompleteUsable && conversionOutcome == .notAttempted) ||
               (evidence.integrity == .complete && conversionOutcome == .definitiveFailure)),
              let remote = intake.manifest.repositorySourceProvenance,
              remote.matchesManagedFallback(evidence),
              extraction.sourceSHA256.caseInsensitiveCompare(repositoryPackage.sha256) == .orderedSame,
              evidence.businessType == .plugin,
              evidence.integrity == .complete || evidence.integrity == .incompleteUsable else {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["远程 DEB 来源信任、索引摘要、包身份或插件业务证据不匹配；拒绝 Managed 接管。"])
        }
        if evidence.integrity == .complete && !remote.matches(evidence) {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["DEBIAN/control 的 Package、Version、Architecture 与已认证 Packages 索引不一致。"])
        }
        if evidence.semanticFindings.contains(where: { $0.hasPrefix("maintainer-script:") }) {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["DEB 含 maintainer scripts；Managed 安装不执行这些脚本，拒绝静默省略其安装语义。"])
        }
        if evidence.semanticFindings.contains(where: { $0.hasPrefix("control-special-file:") }) {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["DEB 含 conffiles/triggers 等 DPKG 专属控制文件；当前 Managed 生命周期没有对应语义，拒绝接管。"])
        }
        if evidence.semanticFindings.contains(where: { $0.hasPrefix("control-relationship:") }) ||
            !(repositoryPackage.depends?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true) {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["DEB 声明 Depends/Pre-Depends/Conflicts/Breaks/Replaces 关系；当前 Managed Adapter 不执行 DPKG 依赖求解或关系语义，拒绝不完整接管。"])
        }
        let fileComponents = extraction.components.filter { $0.kind != .directory }
        guard !fileComponents.isEmpty,
              fileComponents.allSatisfy({ $0.kind == .dynamicLibrary || $0.kind == .filterPlist }),
              !fileComponents.contains(where: { $0.kind == .symlink }) else {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["当前 Managed DEB Adapter 仅接管可完整部署的普通 Dylib 与 Filter Plist；存在资源、可执行文件、符号链接或其他载荷时拒绝部分安装。"])
        }
        let dylibComponents = fileComponents.filter { $0.kind == .dynamicLibrary }
        let dylibPaths = dylibComponents.map(\.relativePath)
        let plistPaths = fileComponents.filter { $0.kind == .filterPlist }.map(\.relativePath)
        guard dylibComponents.allSatisfy({ $0.binaryEvidence != nil && !($0.binaryEvidence?.slices.isEmpty ?? true) }) else {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["至少一个 Dylib 无法由 Binary Intelligence Core 确认 Mach-O 架构；拒绝安装未知或非 Mach-O 文件。"])
        }
        guard !dylibPaths.isEmpty else {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["远程插件 DEB 没有可识别的 Dylib 载荷，不能进入 Managed 插件安装。"])
        }
        guard !plistPaths.isEmpty else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["远程插件 DEB 没有 Filter Plist：进入 Managed Production Path，等待 E3/E4 分析与 E5 Plist 生成/确认；当前不自动安装。"])
        }
        let allPaths = dylibPaths + plistPaths
        let parents = Set(allPaths.map { path in
            let parent = path.split(separator: "/", omittingEmptySubsequences: true).dropLast().joined(separator: "/")
            return parent
        })
        guard parents.count == 1, let parent = parents.first else {
            return .init(route: .rejected, preparedInstall: nil,
                diagnostics: ["远程 DEB 的 Dylib/Plist 不在同一部署目录；当前 E6 Managed 事务不支持跨目录插件载荷。"])
        }
        let componentRoot = parent.isEmpty ? extraction.extractionRoot : extraction.extractionRoot.appendingPathComponent(parent, isDirectory: true)
        guard let rootValues = try? componentRoot.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
              rootValues.isDirectory == true, rootValues.isSymbolicLink != true else {
            return .init(route: .rejected, preparedInstall: nil, diagnostics: ["远程插件载荷目录不存在或不安全。"])
        }
        var payloadPathMap: [String: String] = [:]
        var flattened: [E1PayloadComponentEvidence] = []
        for component in fileComponents {
            let name = URL(fileURLWithPath: component.relativePath).lastPathComponent
            guard payloadPathMap[name] == nil else {
                return .init(route: .rejected, preparedInstall: nil, diagnostics: ["远程 DEB 存在同名 Dylib/Plist，无法建立无歧义身份。"])
            }
            payloadPathMap[name] = component.relativePath
            flattened.append(.init(relativePath: name, kind: component.kind, byteCount: component.byteCount,
                sha256: component.sha256, binaryEvidence: component.binaryEvidence, diagnostics: component.diagnostics))
        }
        let files = try makeFileFacts(flattened, root: componentRoot, packagePayloadPaths: payloadPathMap)
        let dylibs = files.filter { $0.kind == .dynamicLibrary }
        let plists = files.filter { $0.kind == .filterPlist }
        let pairs: [(FileFact, FileFact)]
        if let publishedE1 {
            guard let resolved = resolvePairsFromE1Groups(publishedE1.pluginGroups,
                sourcePaths: evidence.components.filter { $0.kind == .dynamicLibrary || $0.kind == .filterPlist }.map(\.relativePath),
                facts: files), resolved.count == 1 else {
                return .init(route: .nonGreenRequired, preparedInstall: nil,
                    diagnostics: ["远程 DEB 的 E1 Plugin 分组不是唯一、完整且可映射的一组；E6 不重新配对，进入 Production Path。"])
            }
            pairs = resolved
        } else {
            // Compatibility-only path for isolated legacy unit adapters. Production uses
            // the E1 shared-data projection and the branch above.
            do { pairs = try pair(dylibs: dylibs, plists: plists) }
            catch {
                return .init(route: .nonGreenRequired, preparedInstall: nil,
                    diagnostics: ["远程 DEB 缺少已发布 E1 分组且旧式隔离 Adapter 配对失败：\(error.localizedDescription)"])
            }
        }
        guard pairs.count == 1 else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["远程 DEB 存在多个插件配对；进入 Production Path，由后续生产流程拆分身份，当前不合并安装。"])
        }
        let targetSets = pairs.map { Set($0.1.filterBundles.filter(Self.validBundleIdentifier)) }
        let commonTargets = targetSets.dropFirst().reduce(targetSets.first ?? []) { $0.intersection($1) }
        guard let target = commonTargets.sorted().first else {
            return .init(route: .nonGreenRequired, preparedInstall: nil,
                diagnostics: ["远程 DEB 的 Plist 没有共同、可验证的目标 APP Bundle ID：进入 Production Path。"])
        }
        let generated = pairs.contains { Self.isInjectManagerGeneratedPlist(at: $0.1.url) }
        let plistProvenance: PlistProvenance = generated ? .injectManagerGenerated : .native
        let inputFormat: ManagedPackageInputFormat = evidence.integrity == .incompleteUsable
            ? .incompletePluginDEB : .convertedPluginDEBFallback
        let packageID = repositoryPackage.packageIdentifier.lowercased()
        let stableIdentityMaterial = "debian-package:\(packageID)|\(repositoryPackage.architecture.lowercased())"
        let source = ManagedPluginSourceProvenance(kind: .repositoryDownload,
            originalFileName: intake.manifest.files.first?.originalName,
            originalInputSHA256: extraction.sourceSHA256,
            debianPackageIdentifier: packageID,
            debianVersion: evidence.version ?? repositoryPackage.version,
            debianArchitecture: evidence.architecture ?? repositoryPackage.architecture,
            repositoryIdentifier: repositoryPackage.repositoryID.uuidString,
            repositoryName: repositoryPackage.repositoryName,
            repositoryComponent: repositoryPackage.component,
            packageFilename: repositoryPackage.filename,
            downloadURL: repositoryPackage.sourceURL.absoluteString,
            repositoryTrust: .authenticated)
        let prepared = try makePrepared(intake: intake, root: componentRoot, pairs: pairs, target: target,
            injectionDirectory: injectionDirectory, route: .greenPath, provenance: plistProvenance,
            diagnostics: ["Repository-backed Managed Plugin：已核对远端索引 SHA256/大小与 DEB 身份。",
                         evidence.integrity == .complete ? "DEBIAN/control 身份与 Packages 索引一致。" : "DEB 缺少 Control 元数据；仅因远端认证索引与原始 DEB SHA256/大小完全匹配而保留来源身份。",
                         "仅部署完整配对的 Dylib/Filter Plist；未执行 maintainer scripts。"],
            sourceProvenanceOverride: source, inputFormatOverride: inputFormat,
            stableIdentityMaterial: stableIdentityMaterial, repositoryPackage: repositoryPackage,
            debianControlVersion: evidence.version,
            sourceE1AnalysisDigest: publishedE1?.inputManifestDigest)
        return .init(route: .greenPath, preparedInstall: prepared, diagnostics: prepared.diagnostics)
    }

    /// Resolves already-paired E1 DEB component paths to E6's extracted, digest-verified
    /// files. It preserves E1's pairing decision and never creates a new pairing candidate.
    private func resolvePairsFromE1Groups(_ groups: [E1PluginComponentGroup],
        sourcePaths: [String], facts: [FileFact]) -> [(FileFact, FileFact)]? {
        guard groups.count == 1, let group = groups.first, group.pairingStatus == .paired,
              group.dylibPaths.count == 1, group.plistPaths.count == 1 else { return nil }
        func fact(for e1Path: String) -> FileFact? {
            let sourceMatches = sourcePaths.filter { e1Path == $0 || e1Path.hasSuffix("/" + $0) }
            guard sourceMatches.count == 1 else { return nil }
            let name = URL(fileURLWithPath: sourceMatches[0]).lastPathComponent
            let matches = facts.filter { $0.relativePath == name }
            return matches.count == 1 ? matches[0] : nil
        }
        guard let dylib = fact(for: group.dylibPaths[0]),
              let plist = fact(for: group.plistPaths[0]),
              dylib.kind == .dynamicLibrary, plist.kind == .filterPlist,
              group.filterTargetIdentifiers.contains(where: { target in
                  plist.filterBundles.contains(where: { $0.caseInsensitiveCompare(target) == .orderedSame })
              }) else {
            return nil
        }
        return [(dylib, plist)]
    }

    private struct FileFact {
        let relativePath: String
        let url: URL
        let kind: E1PayloadComponentKind
        let sha256: String
        let filterBundles: [String]
        let hasValidFilterDictionary: Bool
        let binaryEvidence: BinaryEvidenceReport?
        let packagePayloadPath: String?
    }

    private func makeFileFacts(_ components: [E1PayloadComponentEvidence], root: URL,
                               packagePayloadPaths: [String: String] = [:]) throws -> [FileFact] {
        var result: [FileFact] = []
        for component in components where component.kind == .dynamicLibrary || component.kind == .filterPlist {
            let url = try ManagedPackageStagedPathSafety.resolve(component.relativePath, under: root)
            let digest = try SHA256Digest.fileHex(at: url).digest
            if let expected = component.sha256, digest != expected.lowercased() { throw ManagedPackagePreparationError.changedArtifact(component.relativePath) }
            if component.kind == .dynamicLibrary {
                guard let evidence = component.binaryEvidence,
                      evidence.sliceCount > 0, !evidence.architectures.isEmpty,
                      evidence.contentSHA256?.caseInsensitiveCompare(digest) == .orderedSame,
                      evidence.availableCapabilities.contains(.machOHeader),
                      evidence.availableCapabilities.contains(.universalBinary),
                      evidence.availableCapabilities.contains(.loadCommands),
                      evidence.slices.count > 0,
                      evidence.slices.allSatisfy({ !$0.architecture.isEmpty && $0.architecture.lowercased() != "unknown" }) else {
                    throw ManagedPackagePreparationError.invalidBinaryIdentity(component.relativePath)
                }
            }
            var bundles: [String] = []
            var validFilter = false
            if component.kind == .filterPlist {
                let data = try Data(contentsOf: url)
                let inspected = E1FilterPlistInspector.inspect(data)
                validFilter = inspected.isValidFilter
                bundles = inspected.targetIdentifiers.map { $0.lowercased() }
            }
            result.append(.init(relativePath: component.relativePath, url: url, kind: component.kind,
                sha256: digest, filterBundles: bundles, hasValidFilterDictionary: validFilter,
                binaryEvidence: component.binaryEvidence, packagePayloadPath: packagePayloadPaths[component.relativePath]))
        }
        return result
    }

    private func pair(dylibs: [FileFact], plists: [FileFact]) throws -> [(FileFact, FileFact)] {
        var pairs: [(FileFact, FileFact)] = []
        var used = Set<String>()
        for dylib in dylibs {
            guard !dylib.relativePath.contains("/") else { throw ManagedPackagePreparationError.ambiguousPairing(dylib.relativePath) }
            let parent = URL(fileURLWithPath: dylib.relativePath).deletingLastPathComponent().path
            let stem = URL(fileURLWithPath: dylib.relativePath).deletingPathExtension().lastPathComponent.lowercased()
            let siblings = plists.filter { $0.hasValidFilterDictionary && URL(fileURLWithPath: $0.relativePath).deletingLastPathComponent().path == parent }
            let exact = siblings.filter { URL(fileURLWithPath: $0.relativePath).deletingPathExtension().lastPathComponent.lowercased() == stem }
            let candidates = exact.count == 1 ? exact : (exact.isEmpty && siblings.count == 1 && dylibs.filter {
                URL(fileURLWithPath: $0.relativePath).deletingLastPathComponent().path == parent
            }.count == 1 ? siblings : [])
            guard candidates.count == 1, let selected = candidates.first, !selected.relativePath.contains("/"),
                  used.insert(selected.relativePath).inserted else {
                throw ManagedPackagePreparationError.ambiguousPairing(dylib.relativePath)
            }
            pairs.append((dylib, selected))
        }
        guard pairs.count == dylibs.count else { throw ManagedPackagePreparationError.missingComponents }
        return pairs
    }

    private static func machOVersionString(_ raw: UInt32) -> String {
        "\((raw >> 16) & 0xffff).\((raw >> 8) & 0xff).\(raw & 0xff)"
    }

    private static func sourceVersionString(_ raw: UInt64) -> String {
        String(format: "0x%016llX", raw)
    }

    private func makePrepared(intake: E1InputIntakeResult, root: URL, pairs: [(FileFact, FileFact)],
        target: String, injectionDirectory: URL, route: ManagedPackagePreparationRoute,
        provenance: PlistProvenance, diagnostics: [String],
        sourceProvenanceOverride: ManagedPluginSourceProvenance? = nil,
        inputFormatOverride: ManagedPackageInputFormat? = nil,
        stableIdentityMaterial: String? = nil,
        repositoryPackage: RepositoryPackageRecord? = nil,
        debianControlVersion: String? = nil,
        sourceE1AnalysisDigest: String? = nil) throws -> PreparedManagedPackageInstall {
        let directory = injectionDirectory.standardizedFileURL
        guard directory.path.hasPrefix("/"), directory.path != "/" else { throw ManagedPackagePreparationError.unsafePath(directory.path) }
        let allNames = pairs.flatMap { [$0.0.url.lastPathComponent, $0.1.url.lastPathComponent] }
        guard Set(allNames.map({ $0.lowercased() })).count == allNames.count else {
            throw ManagedPackagePreparationError.destinationCollision(allNames.joined(separator: ", "))
        }
        let identityMaterial = pairs.map { ($0.0.packagePayloadPath ?? $0.0.relativePath).lowercased() }.sorted().joined(separator: "\n")
        let sourceNames = intake.manifest.files.map { $0.originalName.lowercased() }.sorted().joined(separator: "|")
        let sourceIdentity = stableIdentityMaterial ?? ((sourceNames.isEmpty ? "managed-plugin" : sourceNames) + "|" + identityMaterial)
        let stableIdentityDigest = SHA256Digest.hex(Data(sourceIdentity.utf8))
        let managedID = "im.managed." + String(stableIdentityDigest.prefix(24))
        let pluginID = "im.plugin." + String(stableIdentityDigest.prefix(24))
        let components = pairs.flatMap { pair -> [ManagedPackageManifestComponent] in
            [
                .init(pluginIdentifier: pluginID, sourceRelativePath: pair.0.packagePayloadPath ?? pair.0.relativePath,
                      destinationPath: directory.appendingPathComponent(pair.0.url.lastPathComponent).path,
                      componentKind: "dylib", sha256: pair.0.sha256),
                .init(pluginIdentifier: pluginID, sourceRelativePath: pair.1.packagePayloadPath ?? pair.1.relativePath,
                      destinationPath: directory.appendingPathComponent(pair.1.url.lastPathComponent).path,
                      componentKind: "filterPlist", sha256: pair.1.sha256)
            ]
        }
        let firstInput = intake.manifest.files.first
        let inputFormat: ManagedPackageInputFormat = inputFormatOverride ?? (intake.manifest.files.contains(where: { $0.kind == .zip || $0.kind == .directory || $0.kind == .applicationBundle || $0.kind == .bundleDirectory }) ? .pluginArchive : .dylib)
        let originalDigest: String?
        if intake.manifest.files.count == 1 { originalDigest = firstInput?.sha256 }
        else {
            let aggregate = intake.manifest.files.map { $0.sha256.lowercased() }.sorted().joined(separator: "\n")
            originalDigest = aggregate.isEmpty ? nil : SHA256Digest.hex(Data(aggregate.utf8))
        }
        let displayName = firstInput.map { URL(fileURLWithPath: $0.originalName).deletingPathExtension().lastPathComponent } ?? "Managed Plugin"
        let targetBundleIDs = Array(Set(pairs.flatMap { $0.1.filterBundles }.filter { Self.validBundleIdentifier($0) })).sorted()
        let dylibIdentities = pairs.flatMap { pair -> [ManagedPluginDylibIdentity] in
            let report = pair.0.binaryEvidence
            guard let report, !report.slices.isEmpty else {
                return [.init(componentRelativePath: pair.0.packagePayloadPath ?? pair.0.relativePath, sha256: pair.0.sha256, architecture: "unknown")]
            }
            return report.slices.map { slice in
                ManagedPluginDylibIdentity(componentRelativePath: pair.0.packagePayloadPath ?? pair.0.relativePath, sha256: pair.0.sha256,
                    architecture: slice.architecture, machOUUID: slice.uuid, installName: slice.installName,
                    currentVersionRaw: slice.dylibCurrentVersion, compatibilityVersionRaw: slice.dylibCompatibilityVersion,
                    sourceVersionRaw: slice.sourceVersion.map(Self.sourceVersionString), platform: slice.platform,
                    minimumOS: slice.minimumOS, analyzerVersion: report.analyzerVersion)
            }
        }
        let binaryVersionEvidence = pairs.flatMap { pair -> [ManagedPluginVersionEvidence] in
            guard let report = pair.0.binaryEvidence else { return [] }
            return report.slices.flatMap { slice -> [ManagedPluginVersionEvidence] in
                var evidence: [ManagedPluginVersionEvidence] = []
                if let current = slice.dylibCurrentVersion {
                    evidence.append(.init(value: Self.machOVersionString(current), kind: .machOCurrentVersion,
                        origin: .machOLoadCommand, confidence: .observed, componentRelativePath: pair.0.packagePayloadPath ?? pair.0.relativePath))
                }
                if let source = slice.sourceVersion {
                    evidence.append(.init(value: Self.sourceVersionString(source), kind: .machOSourceVersion,
                        origin: .machOLoadCommand, confidence: .observed, componentRelativePath: pair.0.packagePayloadPath ?? pair.0.relativePath))
                }
                return evidence
            }
        }
        let plistIdentities = pairs.map { pair -> ManagedPluginPlistIdentity in
            let generatedVersion = Self.generatedPlistVersion(at: pair.1.url)
            return ManagedPluginPlistIdentity(componentRelativePath: pair.1.relativePath, sha256: pair.1.sha256,
                provenance: generatedVersion == nil ? .native : .injectManagerGenerated,
                generatorVersion: generatedVersion, targetBundleIdentifiers: pair.1.filterBundles)
        }
        // Repository-backed DEB identity is added only by the dedicated verified DEB path above;
        // ordinary local Green Path continues to retain local-import provenance.
        var versionEvidence = binaryVersionEvidence
        if let repositoryPackage {
            versionEvidence.append(.init(value: repositoryPackage.version, kind: .debianPackageVersion,
                origin: .repositoryPackagesIndex, confidence: .observed))
            if let controlVersion = debianControlVersion {
                versionEvidence.append(.init(value: controlVersion, kind: .debianPackageVersion,
                    origin: .debianControl, confidence: .observed))
            }
        }
        let sourceProvenance = sourceProvenanceOverride ?? ManagedPluginSourceProvenance(kind: .localImport,
            originalFileName: firstInput?.originalName, originalInputSHA256: originalDigest)
        let identity = ManagedPluginIdentityDescriptor(pluginIdentifier: pluginID, displayName: repositoryPackage?.name ?? displayName,
            debianPackageIdentifier: repositoryPackage?.packageIdentifier,
            architecture: Array(Set(dylibIdentities.map(\.architecture).filter { $0 != "unknown" })).sorted().joined(separator: ",").nilIfEmpty,
            source: sourceProvenance, versionEvidence: versionEvidence, dylibs: dylibIdentities, plists: plistIdentities)
        let manifest = ManagedPackageManifest(managedPackageIdentifier: managedID, inputFormat: inputFormat,
            originalFileName: firstInput?.originalName, originalInputSHA256: originalDigest,
            sourceE1BatchIdentifier: intake.manifest.batchIdentifier, sourceE1AnalysisDigest: sourceE1AnalysisDigest,
            pluginIdentifiers: [pluginID], associatedBundleIdentifiers: targetBundleIDs,
            components: components, pluginIdentityDescriptors: [identity])
        let receiptID = UUID().uuidString.lowercased()
        let record = ManagedPackageRecord(managedPackageIdentifier: managedID, displayName: repositoryPackage?.name ?? displayName,
            version: repositoryPackage?.version, architecture: repositoryPackage?.architecture,
            description: repositoryPackage?.description, author: repositoryPackage?.author,
            maintainer: repositoryPackage?.maintainer, homepage: repositoryPackage?.homepage,
            originalFileName: firstInput?.originalName, originalInputSHA256: originalDigest,
            sourceE1BatchIdentifier: intake.manifest.batchIdentifier, sourceE1AnalysisDigest: sourceE1AnalysisDigest,
            inputFormat: inputFormat, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: receiptID,
            pluginIdentifiers: [pluginID], pluginIdentityDescriptors: [identity])
        let operations = pairs.flatMap { pair -> [E6FileOperation] in
            [
                .init(absoluteVerifiedDestination: directory.appendingPathComponent(pair.0.url.lastPathComponent).path,
                      artifactReference: pair.0.url.path, expectedSHA256: pair.0.sha256, operationKind: .install),
                .init(absoluteVerifiedDestination: directory.appendingPathComponent(pair.1.url.lastPathComponent).path,
                      artifactReference: pair.1.url.path, expectedSHA256: pair.1.sha256, operationKind: .install)
            ]
        }
        let plan = E6DeploymentPlan(jobID: intake.job.id, packageIdentity: managedID, operations: operations,
            pluginIdentityDescriptors: [identity])
        return .init(route: route, plistProvenance: provenance, manifest: manifest, record: record, plan: plan,
            targetBundleIdentifier: target, diagnostics: diagnostics)
    }

    private func resolveComponentRoot(_ relative: String, under root: URL) throws -> URL {
        if relative.isEmpty {
            let base = root.standardizedFileURL
            guard let values = try? base.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
                  values.isDirectory == true, values.isSymbolicLink != true else { throw ManagedPackagePreparationError.unsafePath(base.path) }
            return base
        }
        return try ManagedPackageStagedPathSafety.resolve(relative, under: root, requireDirectory: true)
    }

    private static func generatedPlistVersion(at url: URL) -> String? {
        guard let data = try? Data(contentsOf: url), data.count <= 4 * 1024 * 1024,
              let root = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
              (root["InjectManagerGenerated"] as? Bool) == true,
              let version = root["InjectManagerGeneratorVersion"] as? String, !version.isEmpty else { return nil }
        return version
    }
    private static func isInjectManagerGeneratedPlist(at url: URL) -> Bool { generatedPlistVersion(at: url) != nil }

    private static func validBundleIdentifier(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count >= 2 && parts.allSatisfy { part in
            guard let first = part.first else { return false }
            return first.isLetter && part.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
        }
    }
}

private extension String { var nilIfEmpty: String? { isEmpty ? nil : self } }
