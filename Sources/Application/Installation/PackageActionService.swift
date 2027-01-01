import Foundation

/// E9 exposes remote package metadata only. This Application service turns an explicit,
/// user-confirmed detail-page action into one durable InstallJob and delegates all system
/// mutations to the E6 DPKG port. It never installs from a search result or fuzzy local match.
public struct PackageActionService: Sendable {
    private let jobs: InstallJobOrchestrator
    private let dpkg: E6DPKGPackageInstallationService
    private let manager: any E6DPKGPackageManagerPort
    private let inventory: InventoryManagementService

    public init(jobs: InstallJobOrchestrator, dpkg: E6DPKGPackageInstallationService,
                manager: any E6DPKGPackageManagerPort, inventory: InventoryManagementService) {
        self.jobs = jobs; self.dpkg = dpkg; self.manager = manager; self.inventory = inventory
    }

    @discardableResult
    public func install(remote: RepositoryPackageRecord, decision: DEBRoutingDecision,
                        downloadedDEB: URL, userConfirmed: Bool) async throws -> InstallJob {
        try requireConfirmation(userConfirmed)
        let job = try await beginRouted(decision, operation: .install)
        do {
            let digest = try SHA256Digest.fileHex(at: downloadedDEB).digest
            try validateDPKGDecision(decision, remote: remote, downloadedDEB: downloadedDEB, digest: digest, operation: .install)
            try await persistIntent(job: job, operation: .install, packageID: remote.packageIdentifier, version: remote.version, architecture: remote.architecture, digest: digest, purge: false, routingDecision: decision)
            _ = try await advanceRoutedJob(job.id)
            try await markIntent(job.id, phase: .executing)
            let result = try await dpkg.install(.init(stagedDEBPath: downloadedDEB.standardizedFileURL.path,
                sha256: digest, packageIdentifier: remote.packageIdentifier, version: remote.version, architecture: remote.architecture))
            try requireInstalled(result, packageID: remote.packageIdentifier, version: remote.version)
            try await markIntent(job.id, phase: .commandReturned)
            _ = try await jobs.apply(.verificationStarted, to: job.id)
            try await markIntent(job.id, phase: .verifying)
            _ = try await jobs.apply(.inventoryCommitStarted, to: job.id)
            try await markIntent(job.id, phase: .inventoryCommitting)
            let report = try await inventory.scanInventory()
            guard report.isAuthoritative && report.isComplete else { throw PackageActionError.inventoryNotAuthoritative }
            _ = try await jobs.apply(.completed, to: job.id)
            try await markIntent(job.id, phase: .committed)
            return try await jobs.find(job.id) ?? job
        } catch {
            await recordFailure(error, jobID: job.id)
            throw error
        }
    }

    /// Executes a user-confirmed local DEB through the same DPKG lane used by repository
    /// packages. The E1 evidence is re-bound to the staged file by SHA-256 and byte count;
    /// no repository provenance is required, but a sealed complete-DEB record is mandatory.
    @discardableResult
    public func installLocal(evidence: DEBInspectionEvidence, decision: DEBRoutingDecision,
                             stagedDEB: URL, userConfirmed: Bool,
                             operation: InstallJobOperation = .install) async throws -> InstallJob {
        try requireConfirmation(userConfirmed)
        guard [.install, .update, .reinstall].contains(operation) else {
            throw PackageActionError.routingDecisionRejected
        }
        guard evidence.integrity == .complete,
              evidence.hasControlArchive, evidence.hasPayloadArchive,
              let packageID = evidence.packageIdentifier, !packageID.isEmpty,
              let version = evidence.version, !version.isEmpty,
              evidence.provenance.validator == "InjectManager.DEBIntegrityInspector",
              let expectedDigest = evidence.provenance.sourceSHA256,
              expectedDigest.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              evidence.provenance.sourceByteCount > 0,
              evidence.evidenceDigest == evidence.calculatedEvidenceDigest else {
            throw PackageActionError.localDEBEvidenceRejected
        }
        let allowed: Set<DEBRoutingAction> = [.installOriginalWithDPKG, .installConvertedDEBWithDPKG]
        guard allowed.contains(decision.action), decision.installationOwner == .dpkgPackage,
              decision.jobIdentifier.range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil,
              (decision.executionArtifactSHA256 ?? decision.sourceSHA256)?.caseInsensitiveCompare(expectedDigest) == .orderedSame,
              decision.businessType == evidence.businessType,
              decision.integrity == .complete,
              Self.hasValidE1E7Seal(decision) else {
            throw PackageActionError.routingDecisionRejected
        }
        let beforePackage = try await manager.query(packageIdentifier: packageID)
        if operation == .update {
            guard beforePackage.state == .installed, let previousVersion = beforePackage.installedVersion,
                  DebianVersionComparator().compare(version, previousVersion) == .orderedDescending else {
                throw PackageActionError.noNewerLocalVersion
            }
        } else if operation == .reinstall {
            // Match the remote reinstall boundary: the package must be installed, but the
            // selected local DEB is passed to dpkg and verified after execution.
            guard beforePackage.state == .installed else {
                throw PackageActionError.localPackageNotHealthy
            }
        }
        let job = try await beginRoutedLocal(decision, operation: operation)
        do {
            let actual = try SHA256Digest.fileHex(at: stagedDEB)
            guard actual.digest.caseInsensitiveCompare(expectedDigest) == .orderedSame,
                  actual.byteCount == evidence.provenance.sourceByteCount else {
                throw PackageActionError.localDEBEvidenceRejected
            }
            try await persistIntent(job: job, operation: operation, packageID: packageID, version: version,
                                    previousVersion: beforePackage.installedVersion,
                                    architecture: evidence.architecture, digest: actual.digest, purge: false, routingDecision: decision)
            _ = try await advanceRoutedJob(job.id)
            try await markIntent(job.id, phase: .executing)
            let result = try await dpkg.install(.init(stagedDEBPath: stagedDEB.standardizedFileURL.path,
                sha256: actual.digest, packageIdentifier: packageID, version: version,
                architecture: evidence.architecture))
            try requireInstalled(result, packageID: packageID, version: version)
            try await markIntent(job.id, phase: .commandReturned)
            try await finishVerified(job.id)
            return try await jobs.find(job.id) ?? job
        } catch {
            await recordFailure(error, jobID: job.id)
            throw error
        }
    }

    @discardableResult
    public func update(remote: RepositoryPackageRecord, local: InventoryDPKGPackage, decision: DEBRoutingDecision,
                       downloadedDEB: URL, userConfirmed: Bool) async throws -> InstallJob {
        guard local.packageIdentifier.caseInsensitiveCompare(remote.packageIdentifier) == .orderedSame else {
            throw PackageActionError.identityMismatch
        }
        guard local.currentState == .installed else { throw PackageActionError.localPackageNotHealthy }
        guard local.desiredAction != .hold else { throw PackageActionError.packageHeld }
        guard remote.architecture == "all" || local.architecture == "all" ||
                local.architecture.caseInsensitiveCompare(remote.architecture) == .orderedSame else {
            throw PackageActionError.architectureMismatch
        }
        let versionComparison = DebianVersionComparator().compare(remote.version, local.version ?? "0")
        guard versionComparison == .orderedDescending else { throw PackageActionError.noNewerRemoteVersion }
        try requireConfirmation(userConfirmed)
        let job = try await beginRouted(decision, operation: .update)
        do {
            let digest = try SHA256Digest.fileHex(at: downloadedDEB).digest
            try validateDPKGDecision(decision, remote: remote, downloadedDEB: downloadedDEB, digest: digest, operation: .update)
            try await persistIntent(job: job, operation: .update, packageID: remote.packageIdentifier, version: remote.version, previousVersion: local.version, architecture: remote.architecture, digest: digest, purge: false, routingDecision: decision)
            _ = try await advanceRoutedJob(job.id)
            try await markIntent(job.id, phase: .executing)
            let result = try await dpkg.install(.init(stagedDEBPath: downloadedDEB.standardizedFileURL.path,
                sha256: digest, packageIdentifier: remote.packageIdentifier, version: remote.version, architecture: remote.architecture))
            try requireInstalled(result, packageID: remote.packageIdentifier, version: remote.version)
            try await markIntent(job.id, phase: .commandReturned)
            try await finishVerified(job.id)
            return try await jobs.find(job.id) ?? job
        } catch { await recordFailure(error, jobID: job.id); throw error }
    }

    @discardableResult
    public func reinstall(remote: RepositoryPackageRecord, local: InventoryDPKGPackage, decision: DEBRoutingDecision,
                          downloadedDEB: URL, userConfirmed: Bool) async throws -> InstallJob {
        guard local.packageIdentifier.caseInsensitiveCompare(remote.packageIdentifier) == .orderedSame,
              local.currentState == .installed else { throw PackageActionError.identityMismatch }
        guard local.desiredAction != .hold else { throw PackageActionError.packageHeld }
        guard remote.architecture == "all" || local.architecture == "all" ||
                local.architecture.caseInsensitiveCompare(remote.architecture) == .orderedSame else {
            throw PackageActionError.architectureMismatch
        }
        try requireConfirmation(userConfirmed)
        let job = try await beginRouted(decision, operation: .reinstall)
        do {
            let digest = try SHA256Digest.fileHex(at: downloadedDEB).digest
            try validateDPKGDecision(decision, remote: remote, downloadedDEB: downloadedDEB, digest: digest, operation: .reinstall)
            try await persistIntent(job: job, operation: .reinstall, packageID: remote.packageIdentifier, version: remote.version, previousVersion: local.version, architecture: remote.architecture, digest: digest, purge: false, routingDecision: decision)
            _ = try await advanceRoutedJob(job.id)
            try await markIntent(job.id, phase: .executing)
            let result = try await dpkg.install(.init(stagedDEBPath: downloadedDEB.standardizedFileURL.path,
                sha256: digest, packageIdentifier: remote.packageIdentifier, version: remote.version, architecture: remote.architecture))
            try requireInstalled(result, packageID: remote.packageIdentifier, version: remote.version)
            try await markIntent(job.id, phase: .commandReturned)
            try await finishVerified(job.id)
            return try await jobs.find(job.id) ?? job
        } catch { await recordFailure(error, jobID: job.id); throw error }
    }

    @discardableResult
    public func uninstall(local: InventoryDPKGPackage, purge: Bool = false,
                          userConfirmed: Bool) async throws -> InstallJob {
        try requireConfirmation(userConfirmed)
        let job = try await begin(operation: .uninstall)
        do {
            _ = try await jobs.apply(.inputIdentified, to: job.id)
            _ = try await jobs.apply(.packageClassified, to: job.id)
            _ = try await jobs.apply(.routeSelected, to: job.id)
            _ = try await jobs.apply(.installationPlanned, to: job.id)

            // E8 can lag an external Cydia/Sileo/dpkg removal. The live package database
            // is authoritative for whether a remove command still needs to be dispatched.
            let before = try await manager.query(packageIdentifier: local.packageIdentifier)
            let alreadyAbsent = before.state == .notInstalled
            if !alreadyAbsent {
                guard before.state == .installed, !local.essential else {
                    if local.essential { throw PackageActionError.essentialPackageProtected }
                    throw PackageActionError.localPackageNotHealthy
                }
            }

            let intent = DPKGExecutionIntent(jobID: job.id, operation: .uninstall, packageIdentifier: local.packageIdentifier, previousVersion: before.installedVersion ?? local.version, purge: purge)
            try await jobs.saveDPKGIntent(intent)
            _ = try await jobs.apply(.executionStarted, to: job.id)
            try await markIntent(job.id, phase: .executing)

            if alreadyAbsent {
                // dpkg already removed the payload (possibly leaving config files); do not
                // invoke `dpkg -r` again and mistake "not installed" for an action failure.
                try await markIntent(job.id, phase: .commandReturned)
            } else {
                let removed = try await dpkg.remove(packageIdentifier: local.packageIdentifier, purge: purge)
                guard removed.state == .notInstalled else {
                    throw PackageActionError.executionNotVerified(removed.diagnostic)
                }
                try await markIntent(job.id, phase: .commandReturned)
            }
            _ = try await jobs.apply(.verificationStarted, to: job.id)
            try await markIntent(job.id, phase: .verifying)
            _ = try await jobs.apply(.inventoryCommitStarted, to: job.id)
            try await markIntent(job.id, phase: .inventoryCommitting)
            let report = try await inventory.scanInventory()
            guard report.isAuthoritative && report.isComplete else { throw PackageActionError.inventoryNotAuthoritative }
            _ = try await jobs.apply(.completed, to: job.id)
            try await markIntent(job.id, phase: .committed)
            return try await jobs.find(job.id) ?? job
        } catch { await recordFailure(error, jobID: job.id); throw error }
    }

    private func begin(operation: InstallJobOperation) async throws -> InstallJob {
        try await jobs.create(operation: operation)
    }
    private func beginRouted(_ decision: DEBRoutingDecision, operation: InstallJobOperation) async throws -> InstallJob {
        let id = InstallJobID(decision.jobIdentifier)
        guard let job = try await jobs.find(id), job.operation == operation,
              (job.state == .packageClassified || job.state == .inputIdentified) else {
            throw PackageActionError.installJobMismatch
        }
        return job
    }
    private func beginRoutedLocal(_ decision: DEBRoutingDecision, operation: InstallJobOperation) async throws -> InstallJob {
        let id = InstallJobID(decision.jobIdentifier)
        guard let job = try await jobs.find(id), job.operation == operation,
              (job.state == .packageClassified || job.state == .inputIdentified) else {
            throw PackageActionError.installJobMismatch
        }
        return job
    }
    private func advanceRoutedJob(_ id: InstallJobID) async throws {
        let current = try await jobs.find(id)
        if current?.state == .inputIdentified { _ = try await jobs.apply(.packageClassified, to: id) }
        _ = try await jobs.apply(.routeSelected, to: id)
        _ = try await jobs.apply(.installationPlanned, to: id)
        _ = try await jobs.apply(.executionStarted, to: id)
    }
    private func validateDPKGDecision(_ decision: DEBRoutingDecision, remote: RepositoryPackageRecord,
                                      downloadedDEB: URL, digest: String, operation: InstallJobOperation) throws {
        let fileSize = (try? FileManager.default.attributesOfItem(atPath: downloadedDEB.path)[.size] as? NSNumber)?.int64Value
        let allowed: Set<DEBRoutingAction> = [.installOriginalWithDPKG, .installConvertedDEBWithDPKG]
        guard remote.trust == .authenticated,
              remote.size > 0, fileSize == remote.size,
              remote.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              decision.sourceSHA256?.caseInsensitiveCompare(remote.sha256) == .orderedSame,
              (decision.executionArtifactSHA256 ?? decision.sourceSHA256)?.caseInsensitiveCompare(digest) == .orderedSame,
              allowed.contains(decision.action), decision.installationOwner == .dpkgPackage,
              decision.integrity == .complete,
              decision.businessType == .plugin || decision.businessType == .software,
              Self.hasValidE1E7Seal(decision),
              decision.jobIdentifier.range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil,
              !remote.packageIdentifier.isEmpty, !remote.version.isEmpty else {
            throw PackageActionError.routingDecisionRejected
        }
        if operation == .update || operation == .reinstall {
            guard decision.action == .installOriginalWithDPKG || decision.action == .installConvertedDEBWithDPKG else {
                throw PackageActionError.routingDecisionRejected
            }
        }
    }
    private static func hasValidE1E7Seal(_ decision: DEBRoutingDecision) -> Bool {
        guard let source = decision.sourceSHA256,
              source.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              let artifact = decision.executionArtifactSHA256,
              artifact.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              decision.sourceE7ProfileCapturedAt != nil,
              decision.sourceE7DeploymentPreflight == .candidate,
              decision.sourceE7AnalysisGate == .allowed else { return false }
        if decision.sourceE1BatchIdentifier == nil && decision.sourceE1AnalysisDigest == nil { return true }
        return !(decision.sourceE1BatchIdentifier ?? "").isEmpty &&
            decision.sourceE1AnalysisDigest?.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil
    }

    private func finishVerified(_ id: InstallJobID) async throws {
        _ = try await jobs.apply(.verificationStarted, to: id)
        try await markIntent(id, phase: .verifying)
        _ = try await jobs.apply(.inventoryCommitStarted, to: id)
        try await markIntent(id, phase: .inventoryCommitting)
        let report = try await inventory.scanInventory()
        guard report.isAuthoritative && report.isComplete else { throw PackageActionError.inventoryNotAuthoritative }
        _ = try await jobs.apply(.completed, to: id)
        try await markIntent(id, phase: .committed)
    }
    private func persistIntent(job: InstallJob, operation: InstallJobOperation, packageID: String, version: String, previousVersion: String? = nil, architecture: String?, digest: String, purge: Bool, routingDecision: DEBRoutingDecision? = nil) async throws {
        let before = try await manager.query(packageIdentifier: packageID)
        if operation == .update || operation == .reinstall {
            guard before.state == .installed, let previousVersion, before.installedVersion == previousVersion else {
                throw PackageActionError.localPackageNotHealthy
            }
        }
        let intent = DPKGExecutionIntent(jobID: job.id, operation: operation, packageIdentifier: packageID, requestedVersion: version, previousVersion: previousVersion ?? (before.state == .installed ? before.installedVersion : nil), architecture: architecture, debSHA256: digest, purge: purge, routingDecision: routingDecision)
        try await jobs.saveDPKGIntent(intent)
    }
    private func markIntent(_ id: InstallJobID, phase: DPKGExecutionPhase) async throws {
        guard var intent = try await jobs.dpkgIntent(jobID: id) else { return }
        intent.phase = phase; intent.updatedAt = .now; try await jobs.updateDPKGIntent(intent)
    }
    private func requireConfirmation(_ confirmed: Bool) throws {
        guard confirmed else { throw PackageActionError.userConfirmationRequired }
    }
    private func requireInstalled(_ result: E6DPKGInstallResult, packageID: String, version: String) throws {
        guard result.packageIdentifier.caseInsensitiveCompare(packageID) == .orderedSame,
              result.state == .installed, result.installedVersion == version else {
            throw PackageActionError.executionNotVerified(result.diagnostic)
        }
    }
    private func recordFailure(_ error: Error, jobID: InstallJobID) async {
        let current = try? await jobs.find(jobID)
        guard let current, current.state != .completed, current.state != .failed,
              current.state != .needsReconciliation, current.state != .failedRolledBack else { return }
        if current.state == .executing || current.state == .verifying || current.state == .inventoryCommitting {
            _ = try? await jobs.apply(.reconciliationRequired(code: "PACKAGE_ACTION_REQUIRES_RECONCILIATION"), to: jobID)
        } else {
            _ = try? await jobs.apply(.failed(code: "PACKAGE_ACTION_FAILED"), to: jobID)
        }
    }
}

public enum PackageActionError: Error, LocalizedError, Equatable {
    case userConfirmationRequired, identityMismatch, installJobMismatch, routingDecisionRejected
    case noNewerRemoteVersion, noNewerLocalVersion, localPackageNotHealthy, packageHeld
    case architectureMismatch, essentialPackageProtected, inventoryNotAuthoritative, localDEBEvidenceRejected
    case executionNotVerified(String)
    case looseComponentUnsupported(String)
    public var errorDescription: String? {
        switch self {
        case .userConfirmationRequired: return "Package 操作必须由用户在详情页明确确认。"
        case .identityMismatch: return "远端 Package 与本机 DPKG 身份不匹配。"
        case .installJobMismatch: return "找不到与路由决策对应、且处于可执行阶段的 InstallJob。"
        case .routingDecisionRejected: return "E1/E7 路由决策不允许此 DPKG 操作，或决策摘要与下载文件不一致。"
        case .noNewerRemoteVersion: return "远端版本并不高于本机版本；更新操作已拒绝。"
        case .noNewerLocalVersion: return "所选 DEB 版本并不高于本机版本；更新操作已拒绝。若要覆盖同版本，请使用重装。"
        case .localPackageNotHealthy: return "本机 DPKG 状态不是完整安装状态，拒绝执行操作。"
        case .packageHeld: return "该 Package 已被 DPKG Hold，拒绝自动更新。"
        case .architectureMismatch: return "远端与本机 Package 架构不匹配。"
        case .essentialPackageProtected: return "Essential Package 受保护，InjectManager 不允许直接卸载。"
        case .inventoryNotAuthoritative: return "操作后本机库存扫描未达到权威状态，任务需要对账。"
        case .localDEBEvidenceRejected: return "本地 DEB 文件与 E1 已封存的完整性、身份或 SHA-256 证据不一致，拒绝交给 DPKG。"
        case .executionNotVerified(let diagnostic): return "E6 执行结果未能验证：\(diagnostic)"
        case .looseComponentUnsupported(let message): return message
        }
    }
}
