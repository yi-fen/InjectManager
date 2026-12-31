import Foundation

/// B48-G: repository-backed Managed Package update orchestration.
/// It deliberately does not convert DEBs, resolve DPKG dependencies, or update DPKG-owned packages.
public actor ManagedRepositoryUpdateWorkflow {
    private let downloader: RepositoryPackageDownloadService
    private let catalog: any RepositoryCatalogRepository
    private let intake: E1InputIntakeService
    /// E1 is the sole business-identity and integrity analyzer for every production input path.
    private let e1Analysis: E1PackageAnalysisService
    /// Extraction-only adapter: it consumes E1 evidence and must not reclassify the package.
    private let inspector: DEBArchiveValidator
    private let preparation: ManagedPackagePreparationService
    private let lifecycle: ManagedPackageLifecycleWorkflow
    private let jobs: InstallJobOrchestrator
    private let routing: DEBRoutingPolicyService
    private let environment: EnvironmentProfileService
    private let dpkgOwnershipInspector: DPKGFileOwnershipInspector
    private let injectionDirectory: URL
    private let downloadDirectory: URL
    private let comparator: DebianVersionComparator
    private var inFlightPackageIdentifiers = Set<String>()

    public init(downloader: RepositoryPackageDownloadService, catalog: any RepositoryCatalogRepository,
                intake: E1InputIntakeService,
                e1Analysis: E1PackageAnalysisService, inspector: DEBArchiveValidator, preparation: ManagedPackagePreparationService,
                lifecycle: ManagedPackageLifecycleWorkflow, jobs: InstallJobOrchestrator,
                routing: DEBRoutingPolicyService,
                environment: EnvironmentProfileService, dpkgOwnershipInspector: DPKGFileOwnershipInspector,
                injectionDirectory: URL, downloadDirectory: URL,
                comparator: DebianVersionComparator = .init()) {
        self.downloader = downloader
        self.catalog = catalog
        self.intake = intake
        self.e1Analysis = e1Analysis
        self.inspector = inspector
        self.preparation = preparation
        self.lifecycle = lifecycle
        self.jobs = jobs
        self.routing = routing
        self.environment = environment
        self.dpkgOwnershipInspector = dpkgOwnershipInspector
        self.injectionDirectory = injectionDirectory.standardizedFileURL
        self.downloadDirectory = downloadDirectory.standardizedFileURL
        self.comparator = comparator
    }

    /// Downloads a verified repository candidate, proves it is the exact upstream identity of
    /// an already repository-backed Managed Package, prepares an E6 replacement plan, then
    /// commits the new E8 Manifest/Receipt using the existing compare-and-swap lifecycle.
    /// This production entry currently supports only genuinely incomplete plugin DEBs.
    /// E1PackageAnalysisService is the only classifier; DEBArchiveValidator is extraction-only here.
    /// Complete DEBs are fail-closed until E2 exposes a source/job-bound execution result.
    @discardableResult
    public func update(package: ManagedPackageRecord, from candidate: RepositoryPackageRecord,
                       userConfirmed: Bool) async throws -> InstallJob {
        guard userConfirmed else { throw ManagedRepositoryUpdateError.confirmationRequired }
        guard inFlightPackageIdentifiers.insert(package.managedPackageIdentifier).inserted else {
            throw ManagedRepositoryUpdateError.updateAlreadyInProgress
        }
        defer { inFlightPackageIdentifiers.remove(package.managedPackageIdentifier) }
        _ = try ManagedRepositoryUpdateEligibility.validate(package: package, candidate: candidate, comparator: comparator)
        try await validateCurrentRepositorySnapshot(for: candidate)

        try Task.checkCancellation()
        let downloaded = try await downloader.download(candidate, to: downloadDirectory)
        try Task.checkCancellation()

        let provenance = E1RepositorySourceProvenance(repositoryPackage: candidate)
        let staged = try await intake.accept([downloaded], suggestedTargetBundleIdentifier: nil,
            operation: .update, repositorySourceProvenance: provenance)
        guard let stagedFile = staged.manifest.files.first, staged.manifest.files.count == 1,
              stagedFile.kind == .deb || stagedFile.kind == .unverifiedDEB else {
            throw ManagedRepositoryUpdateError.packageEvidenceMismatch
        }
        let stagedDEB = staged.stagedDirectory.appendingPathComponent(stagedFile.relativePath)
        let preparedUpdate: PreparedManagedPackageUpdate
        do {
            // Analyze exactly once through E1. The result is persisted and published by E1;
            // this workflow only consumes its DEB evidence and never invokes a second inspector.
            let e1 = try await e1Analysis.analyze(staged, depth: .full)
            try Task.checkCancellation()
            let evidence = try Self.requireE1ManagedUpdateEvidence(e1, manifest: staged.manifest,
                provenance: provenance)
            let routeEnvironment = try await environment.profileAndPublish()
            let initialDecisions = try await routing.decide(e1Result: e1, environment: routeEnvironment)
            guard let initialDecision = initialDecisions.decisions.first(where: {
                $0.sourceSHA256?.caseInsensitiveCompare(evidence.provenance.sourceSHA256 ?? "") == .orderedSame
            }), initialDecision.sourceE1BatchIdentifier == e1.batchIdentifier,
               initialDecision.sourceE1AnalysisDigest == e1.inputManifestDigest,
               initialDecision.action == .managedPackageAdmissionRequired ||
               initialDecision.action == .managedPackageInstallCandidate else {
                if evidence.integrity == .complete {
                    throw ManagedRepositoryUpdateError.conversionFailureRequired
                }
                throw ManagedRepositoryUpdateError.routingRejected("E1 结果未产生与来源摘要绑定的 Managed 准入决策。")
            }
            if evidence.integrity == .complete {
                throw ManagedRepositoryUpdateError.conversionFailureRequired
            } else if evidence.integrity != .incompleteUsable {
                throw ManagedRepositoryUpdateError.packageEvidenceMismatch
            }

            let extractionRoot = staged.stagedDirectory.appendingPathComponent("managed-update-payload-\(UUID().uuidString)", isDirectory: true)
            let extraction = try await inspector.extractVerifiedPluginPayload(from: stagedDEB,
                expectedEvidence: evidence, to: extractionRoot)
            let outcome = try await preparation.prepareRepositoryPluginDEB(intake: staged,
                repositoryPackage: candidate, evidence: evidence, extraction: extraction,
                injectionDirectory: injectionDirectory, conversionOutcome: .notAttempted)
            guard outcome.route == .greenPath, let prepared = outcome.preparedInstall else {
                throw ManagedRepositoryUpdateError.preparationRejected(outcome.diagnostics.joined(separator: "；"))
            }
            preparedUpdate = try await lifecycle.prepareUpdate(prepared, package: package, jobID: staged.job.id)
            let device = await environment.deviceEnvironmentSnapshot()
            let ownership = await dpkgOwnershipInspector.inspect(
                paths: preparedUpdate.plan.operations.map(\.destinationPath), environment: device)
            guard ownership.isClear else {
                throw ManagedRepositoryUpdateError.dpkgOwnershipBlocked(ownership.diagnostics.joined(separator: "；"))
            }
            let admission = ManagedPackageAdmissionEvidence(pluginIdentityConfirmed: true, payloadReadable: true,
                componentManifestComplete: true, deploymentPathsSupported: true, noDPKGFileOwnershipConflict: true,
                lifecycleAndRollbackSupported: true, packageLevelPluginOnlyConfirmed: true,
                diagnostics: ["Repository Package ID/Version/Architecture、单 Plugin Dylib/Plist Manifest、既有 E6 Receipt、目标路径及 DPKG 所有权复核均通过。"])
            let sourceDigest = evidence.provenance.sourceSHA256 ?? ""
            let finalDecisions = try await routing.decide(e1Result: e1, environment: routeEnvironment,
                admissionsBySourceSHA256: [sourceDigest: admission])
            guard let finalDecision = finalDecisions.decisions.first(where: {
                $0.sourceSHA256?.caseInsensitiveCompare(sourceDigest) == .orderedSame
            }), finalDecision.sourceE1BatchIdentifier == e1.batchIdentifier,
               finalDecision.sourceE1AnalysisDigest == e1.inputManifestDigest,
               finalDecision.action == .managedPackageInstallCandidate else {
                throw ManagedRepositoryUpdateError.routingRejected(
                    finalDecisions.decisions.first?.diagnostics.joined(separator: "；") ?? "E1/E7 最终决策缺失。")
            }
            try Task.checkCancellation()
        } catch {
            if let current = try? await jobs.find(staged.job.id),
               ![.completed, .rejected, .unsupported, .failed, .failedRolledBack, .needsReconciliation].contains(current.state) {
                _ = try? await jobs.apply(.failed(code: "MANAGED_REMOTE_UPDATE_PREPARATION_FAILED"), to: staged.job.id)
            }
            throw error
        }
        try Task.checkCancellation()
        return try await lifecycle.update(package: package, newRecord: preparedUpdate.newRecord,
            manifest: preparedUpdate.manifest, plan: preparedUpdate.plan, jobID: preparedUpdate.jobID,
            userConfirmed: true)
    }


    /// Enforces that this production update consumes one authoritative E1 result bound to the
    /// exact accepted manifest and authenticated repository artifact. No fallback inspector is allowed.
    static func requireE1ManagedUpdateEvidence(_ analysis: E1PackageAnalysisResult,
        manifest: E1InputBatchManifest, provenance: E1RepositorySourceProvenance) throws -> DEBInspectionEvidence {
        guard manifest.hasValidEvidenceDigest(),
              analysis.batchIdentifier == manifest.batchIdentifier,
              analysis.installJobIdentifier == manifest.installJobIdentifier,
              analysis.inputManifestDigest == manifest.evidenceDigest,
              analysis.batchComposition == .singleDEB,
              analysis.classificationConfidence == .decisive || analysis.classificationConfidence == .corroborating,
              manifest.files.count == 1,
              let input = analysis.inputs.first, analysis.inputs.count == 1,
              input.stagedRelativePath == manifest.files[0].relativePath,
              input.kind == .deb || input.kind == .unverifiedDEB,
              let evidence = input.debEvidence,
              evidence.integrity == .incompleteUsable,
              evidence.businessType == .plugin,
              provenance.matchesManagedFallback(evidence) else {
            throw ManagedRepositoryUpdateError.packageEvidenceMismatch
        }
        return evidence
    }

    private func validateCurrentRepositorySnapshot(for candidate: RepositoryPackageRecord) async throws {
        let repositories = try await catalog.repositories()
        let currentPackages = try await catalog.packages(repositoryID: candidate.repositoryID)
        try ManagedRepositoryUpdateSnapshotEligibility.validate(
            repository: repositories.first(where: { $0.id == candidate.repositoryID }),
            candidate: candidate, currentPackages: currentPackages)
    }
}

/// Revalidates the live catalog snapshot immediately before a Managed update. A previously
/// authenticated Package record is not sufficient after the source is disabled, edited or expired.
public enum ManagedRepositoryUpdateSnapshotEligibility {
    public static func validate(repository: RepositoryRecord?, candidate: RepositoryPackageRecord,
                                currentPackages: [RepositoryPackageRecord], now: Date = .now) throws {
        guard let repository, repository.isEnabled, repository.refreshState == "verified",
              let lastRefresh = repository.lastRefresh, lastRefresh <= now,
              let pinned = repository.trustedKeyFingerprint?.uppercased(),
              pinned.range(of: "^(?:[A-F0-9]{40}|[A-F0-9]{64})$", options: .regularExpression) != nil,
              let signer = repository.verifiedSignerFingerprint?.uppercased(), signer == pinned,
              let keyringDigest = repository.keyringSHA256,
              keyringDigest.range(of: "^[a-fA-F0-9]{64}$", options: .regularExpression) != nil,
              let releaseDigest = repository.verifiedReleaseSHA256,
              releaseDigest.range(of: "^[a-fA-F0-9]{64}$", options: .regularExpression) != nil else {
            throw ManagedRepositoryUpdateError.repositorySnapshotNotCurrent
        }
        if let validUntil = repository.verifiedReleaseFields?["valid-until"] {
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            let formats = ["EEE, dd MMM yyyy HH:mm:ss z", "EEE, dd MMM yyyy HH:mm:ss 'UTC'"]
            let expiry = formats.lazy.compactMap { format -> Date? in
                formatter.dateFormat = format
                return formatter.date(from: validUntil)
            }.first
            guard let expiry, expiry > now else { throw ManagedRepositoryUpdateError.repositorySnapshotExpired }
        }
        guard currentPackages.contains(where: {
            $0.id == candidate.id && $0.trust == .authenticated &&
            $0.sha256.caseInsensitiveCompare(candidate.sha256) == .orderedSame && $0.size == candidate.size &&
            $0.sourceURL == candidate.sourceURL
        }) else { throw ManagedRepositoryUpdateError.repositorySnapshotNotCurrent }
    }
}

public enum ManagedRepositoryUpdateError: Error, LocalizedError, Equatable {
    case confirmationRequired
    case updateAlreadyInProgress
    case notEligibleManagedPackage
    case repositoryIdentityMismatch
    case installedVersionEvidenceMissing
    case candidateNotNewer
    case invalidDebianVersion
    case repositorySnapshotNotCurrent
    case repositorySnapshotExpired
    case conversionFailureRequired
    case packageEvidenceMismatch
    case routingRejected(String)
    case dpkgOwnershipBlocked(String)
    case preparationRejected(String)

    public var errorDescription: String? {
        switch self {
        case .confirmationRequired: return "远端 Managed Package 更新必须由用户明确确认。"
        case .updateAlreadyInProgress: return "该 Managed Package 已有远端更新任务正在执行。"
        case .notEligibleManagedPackage: return "该对象不是具有可信 Receipt 的单插件 Managed Package 更新候选。"
        case .repositoryIdentityMismatch: return "远端候选与原始 Repository、Debian Package ID 或 Architecture 不完全匹配；不允许按名称猜测更新。"
        case .installedVersionEvidenceMissing: return "本机缺少可追溯到已认证 Packages 索引的 Debian Version 证据。"
        case .candidateNotNewer: return "远端 Debian Version 不高于当前安装版本，不构成更新。"
        case .invalidDebianVersion: return "远端或本机 Debian Version 格式无效，拒绝进行版本比较。"
        case .repositorySnapshotNotCurrent: return "软件源未启用、签名者/Keyring/Release 证据已变化，或候选不属于当前已验证索引快照。"
        case .repositorySnapshotExpired: return "软件源 Release 已超过 Valid-Until，拒绝使用过期远端元数据更新。"
        case .conversionFailureRequired: return "完整插件 DEB 需要 source/job-bound 的真实 E2 definitiveFailure；当前 E2 仅有预检，停止更新。"
        case .packageEvidenceMismatch: return "下载 DEB 的身份、完整性或插件业务证据与已认证远端索引不匹配。"
        case .routingRejected(let reason): return "持久化 DEB 安装策略未允许进入 Managed 更新：\(reason)"
        case .dpkgOwnershipBlocked(let reason): return "E6 更新前 DPKG 路径所有权复核未通过：\(reason)"
        case .preparationRejected(let reason): return "远端 Managed 更新未通过 E6 准入：\(reason)"
        }
    }
}

/// Pure identity/version gate, separately testable from network and E6 execution.
public enum ManagedRepositoryUpdateEligibility {
    @discardableResult
    public static func validate(package: ManagedPackageRecord, candidate: RepositoryPackageRecord,
                                comparator: DebianVersionComparator = .init()) throws -> ManagedPluginIdentityDescriptor {
        guard candidate.trust == .authenticated,
              candidate.size > 0, candidate.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              !candidate.packageIdentifier.isEmpty, !candidate.version.isEmpty,
              !candidate.architecture.isEmpty, candidate.architecture != "unknown",
              package.state == .installed,
              package.managedPackageIdentifier.hasPrefix("im.managed."),
              package.pluginIdentifiers.count == 1,
              package.pluginIdentityDescriptors.count == 1,
              let identity = package.pluginIdentityDescriptors.first else {
            throw ManagedRepositoryUpdateError.notEligibleManagedPackage
        }
        let source = identity.source
        guard source.kind == .repositoryDownload,
              source.repositoryTrust == .authenticated,
              source.repositoryIdentifier?.caseInsensitiveCompare(candidate.repositoryID.uuidString) == .orderedSame,
              source.debianPackageIdentifier?.caseInsensitiveCompare(candidate.packageIdentifier) == .orderedSame,
              source.debianArchitecture?.caseInsensitiveCompare(candidate.architecture) == .orderedSame,
              source.repositoryComponent?.caseInsensitiveCompare(candidate.component) == .orderedSame,
              identity.debianPackageIdentifier?.caseInsensitiveCompare(candidate.packageIdentifier) == .orderedSame,
              package.architecture?.caseInsensitiveCompare(candidate.architecture) == .orderedSame else {
            throw ManagedRepositoryUpdateError.repositoryIdentityMismatch
        }
        guard let installedVersion = source.debianVersion,
              identity.versionEvidence.contains(where: {
                  $0.kind == .debianPackageVersion && $0.origin == .repositoryPackagesIndex && $0.value == installedVersion
              }) else {
            throw ManagedRepositoryUpdateError.installedVersionEvidenceMissing
        }
        guard isValidDebianVersion(installedVersion), isValidDebianVersion(candidate.version) else {
            throw ManagedRepositoryUpdateError.invalidDebianVersion
        }
        guard comparator.compare(candidate.version, installedVersion) == .orderedDescending else {
            throw ManagedRepositoryUpdateError.candidateNotNewer
        }
        return identity
    }

    private static func isValidDebianVersion(_ value: String) -> Bool {
        guard !value.isEmpty, !value.contains(where: { $0.isWhitespace }) else { return false }
        let epochAndUpstream = value.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
        let hasEpoch = epochAndUpstream.count == 2
        if hasEpoch {
            guard !epochAndUpstream[0].isEmpty,
                  epochAndUpstream[0].allSatisfy({ $0.isASCII && $0.isNumber }) else { return false }
        }
        let versionBody = hasEpoch ? String(epochAndUpstream[1]) : value
        let upstreamAndRevision = versionBody.split(separator: "-", maxSplits: Int.max,
            omittingEmptySubsequences: false)
        let hasRevision = upstreamAndRevision.count > 1
        let upstream = hasRevision ? upstreamAndRevision.dropLast().joined(separator: "-") : versionBody
        let revision = hasRevision ? String(upstreamAndRevision.last ?? "") : nil
        guard let first = upstream.first, first.isASCII, first.isNumber,
              upstream.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || ".+-:~".contains($0)) }) else { return false }
        if !hasEpoch && upstream.contains(":") { return false }
        if !hasRevision && upstream.contains("-") { return false }
        if let revision {
            guard !revision.isEmpty,
                  revision.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "+.~".contains($0)) }) else { return false }
        }
        return true
    }
}
