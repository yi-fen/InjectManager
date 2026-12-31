import Foundation

public enum ManagedRecoveryResolution: Sendable { case committed, preCommitRolledBack, resumeUninstallRollback }

/// Production recovery coordinator. Startup only gathers evidence and persists unresolved jobs;
/// state-changing resolution requires an explicit caller decision and a fresh verification.
public struct ManagedPackageRecoveryCoordinator: Sendable {
    private let lifecycle: E6ManagedPackageLifecycleService
    private let journal: any E6LifecycleJournalStore
    private let managedPackageRepository: E6ManagedPackageRepositoryCoordinator
    private let jobs: InstallJobOrchestrator
    private let verifier: CrossStoreReconciliationVerifier

    public init(lifecycle: E6ManagedPackageLifecycleService, journal: any E6LifecycleJournalStore,
                managedPackageRepository: E6ManagedPackageRepositoryCoordinator,
                jobs: InstallJobOrchestrator, verifier: CrossStoreReconciliationVerifier) {
        self.lifecycle = lifecycle; self.journal = journal
        self.managedPackageRepository = managedPackageRepository
        self.jobs = jobs; self.verifier = verifier
    }

    public func recoverAtStartup() async throws -> [CrossStoreReconciliationReport] {
        _ = try await lifecycle.reconcileUnfinishedTransactions()
        // E6 remains the authority. Rebuild E8's derived Managed projection from E6 before
        // classifying a crash window; this repairs a process death between projection and
        // authority commits without treating E8 as an independent source of truth.
        try await managedPackageRepository.reconcileInventoryProjection()
        let entries = try await journal.loadUnfinished()
        var reports: [CrossStoreReconciliationReport] = []
        for entry in entries where (entry.operation == .install || entry.operation == .update || entry.operation == .uninstall) && entry.state == .reconciliationRequired {
            let package = try await managedPackageRepository.managedPackages().first { $0.managedPackageIdentifier == entry.packageIdentifier }
            let manifest = try await managedPackageRepository.managedManifest(packageIdentifier: entry.packageIdentifier)
            let receipt = try await managedPackageRepository.managedInstallReceipt(packageIdentifier: entry.packageIdentifier)
            let report: CrossStoreReconciliationReport
            switch entry.operation {
            case .install:
                report = try await verifier.verifyInstall(journal: entry, package: package, manifest: manifest, inventoryReceipt: receipt)
            case .uninstall:
                report = try await verifier.verifyUninstall(journal: entry, package: package, manifest: manifest, inventoryReceipt: receipt)
            default:
                report = try await verifier.verify(journal: entry, package: package, manifest: manifest, inventoryReceipt: receipt)
            }
            reports.append(report)
            if let job = try await jobs.find(InstallJobID(entry.journalID)), job.state != .needsReconciliation {
                _ = try await jobs.apply(.reconciliationRequired(code: "CROSS_STORE_\(report.outcome.rawValue.uppercased())"), to: job.id)
            }
        }
        // Repair the narrow crash window where the verified Journal terminal state was persisted
        // but the corresponding InstallJob transition was not.
        for job in try await jobs.recoverableJobs() where job.state == .needsReconciliation {
            guard let terminal = try await journal.load(journalID: job.id.rawValue) else { continue }
            if terminal.state == .committed {
                _ = try await jobs.apply(.reconciliationConfirmedCommitted, to: job.id)
            } else if terminal.state == .rolledBack {
                _ = try await jobs.apply(.reconciliationConfirmedRolledBack, to: job.id)
            }
        }
        return reports
    }

    /// Explicitly resolves only evidence states that permit a safe repository transition.
    /// Deployment files are never replayed or mutated by this method.
    public func resolve(journalID: String, as resolution: ManagedRecoveryResolution, userConfirmed: Bool) async throws {
        guard userConfirmed, var entry = try await journal.load(journalID: journalID),
              (entry.operation == .install || entry.operation == .update || entry.operation == .uninstall),
              entry.state == .reconciliationRequired || (entry.operation == .uninstall && entry.state == .rollbackRequired) else {
            throw ManagedRecoveryCoordinatorError.confirmationOrJournalInvalid
        }
        let package = try await managedPackageRepository.managedPackages().first { $0.managedPackageIdentifier == entry.packageIdentifier }
        let manifest = try await managedPackageRepository.managedManifest(packageIdentifier: entry.packageIdentifier)
        let receipt = try await managedPackageRepository.managedInstallReceipt(packageIdentifier: entry.packageIdentifier)
        var report: CrossStoreReconciliationReport
        switch entry.operation {
        case .install:
            report = try await verifier.verifyInstall(journal: entry, package: package, manifest: manifest, inventoryReceipt: receipt)
        case .uninstall:
            report = try await verifier.verifyUninstall(journal: entry, package: package, manifest: manifest, inventoryReceipt: receipt)
        default:
            report = try await verifier.verify(journal: entry, package: package, manifest: manifest, inventoryReceipt: receipt)
        }
        let jobID = InstallJobID(journalID)

        switch (resolution, report.outcome) {
        case (.resumeUninstallRollback, .partialUninstallRollback) where entry.operation == .uninstall:
            try await lifecycle.resumeUninstallRollback(journalID: journalID, packageIdentifier: entry.packageIdentifier)
            // Re-read durable state and all stores after the idempotent file rollback; only then
            // may the repository identity be removed.
            guard let resumed = try await journal.load(journalID: journalID),
                  resumed.state == .inventoryCommitPending else {
                throw ManagedRecoveryCoordinatorError.evidenceDoesNotPermitResolution(report.outcome)
            }
            try await managedPackageRepository.removeManagedPackage(packageIdentifier: entry.packageIdentifier)
            let refreshedPackage = try await managedPackageRepository.managedPackages().first { $0.managedPackageIdentifier == entry.packageIdentifier }
            let refreshedManifest = try await managedPackageRepository.managedManifest(packageIdentifier: entry.packageIdentifier)
            let refreshedReceipt = try await managedPackageRepository.managedInstallReceipt(packageIdentifier: entry.packageIdentifier)
            report = try await verifier.verifyUninstall(journal: resumed, package: refreshedPackage,
                manifest: refreshedManifest, inventoryReceipt: refreshedReceipt)
            guard report.outcome == .committedConsistent else {
                throw ManagedRecoveryCoordinatorError.evidenceDoesNotPermitResolution(report.outcome)
            }

        case (.committed, .filesystemMatchesNewButIdentityAbsent) where entry.operation == .install:
            // The journal contains the exact prevalidated registration payload. Only an explicit
            // user decision may complete the E6/E8 saga after proving every installed file hash.
            guard let record = entry.managedPackageRecord,
                  let manifest = entry.managedPackageManifest,
                  let installReceipt = entry.managedInstallReceipt,
                  record.managedPackageIdentifier == entry.packageIdentifier,
                  manifest.managedPackageIdentifier == entry.packageIdentifier,
                  installReceipt.deploymentReceipt == entry.deploymentReceipt else {
                throw ManagedRecoveryCoordinatorError.evidenceDoesNotPermitResolution(report.outcome)
            }
            try await managedPackageRepository.registerInstalledManagedPackage(record, manifest: manifest, receipt: installReceipt)
            let refreshedPackage = try await managedPackageRepository.managedPackages().first { $0.managedPackageIdentifier == entry.packageIdentifier }
            let refreshedManifest = try await managedPackageRepository.managedManifest(packageIdentifier: entry.packageIdentifier)
            let refreshedReceipt = try await managedPackageRepository.managedInstallReceipt(packageIdentifier: entry.packageIdentifier)
            report = try await verifier.verifyInstall(journal: entry, package: refreshedPackage,
                manifest: refreshedManifest, inventoryReceipt: refreshedReceipt)
            guard report.outcome == .committedConsistent else {
                throw ManagedRecoveryCoordinatorError.evidenceDoesNotPermitResolution(report.outcome)
            }

        case (.committed, .filesystemRestoredButIdentityPresent) where entry.operation == .uninstall:
            // E8 projection removal may have completed while E6 authority removal did not.
            // Repeating the repository saga is safe only after the filesystem is proven restored
            // and the surviving identity exactly matches the installed Receipt.
            try await managedPackageRepository.removeManagedPackage(packageIdentifier: entry.packageIdentifier)
            let refreshedPackage = try await managedPackageRepository.managedPackages().first { $0.managedPackageIdentifier == entry.packageIdentifier }
            let refreshedManifest = try await managedPackageRepository.managedManifest(packageIdentifier: entry.packageIdentifier)
            let refreshedReceipt = try await managedPackageRepository.managedInstallReceipt(packageIdentifier: entry.packageIdentifier)
            report = try await verifier.verifyUninstall(journal: entry, package: refreshedPackage,
                manifest: refreshedManifest, inventoryReceipt: refreshedReceipt)
            guard report.outcome == .committedConsistent else {
                throw ManagedRecoveryCoordinatorError.evidenceDoesNotPermitResolution(report.outcome)
            }

        case (.committed, .committedConsistent):
            break

        case (.preCommitRolledBack, .preCommitConsistent):
            try await lifecycle.recordVerifiedReconciliation(journalID: journalID, resolvedState: .rolledBack,
                diagnostic: "用户确认：E6 文件与 E8 库存均保持操作前状态；未执行文件写入。")
            if let job = try await jobs.find(jobID), job.state == .needsReconciliation {
                _ = try await jobs.apply(.reconciliationConfirmedRolledBack, to: jobID)
            }
            return

        default:
            throw ManagedRecoveryCoordinatorError.evidenceDoesNotPermitResolution(report.outcome)
        }

        try await lifecycle.recordVerifiedReconciliation(journalID: journalID, resolvedState: .committed,
            diagnostic: "用户确认：文件系统与 E6/E8 Managed 身份已重新核对一致；恢复提交状态。")
        if let job = try await jobs.find(jobID), job.state == .needsReconciliation {
            _ = try await jobs.apply(.reconciliationConfirmedCommitted, to: jobID)
        }
    }
}

public enum ManagedRecoveryCoordinatorError: Error, LocalizedError, Sendable {
    case confirmationOrJournalInvalid
    case evidenceDoesNotPermitResolution(CrossStoreReconciliationOutcome)
    public var errorDescription: String? {
        switch self {
        case .confirmationOrJournalInvalid: return "需要用户明确确认，且事务必须处于待对账状态。"
        case .evidenceDoesNotPermitResolution(let outcome): return "当前证据状态 \(outcome.rawValue) 不允许执行该恢复决策。"
        }
    }
}
