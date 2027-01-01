import Foundation

/// One user-confirmed Managed Package workflow. single Green Path preparation is separated from execution.
public struct ManagedPackageInstallWorkflow: Sendable {
    private let preparation: ManagedPackagePreparationService
    private let installer: E6ManagedPackageInstaller
    private let jobs: InstallJobOrchestrator
    private let inventory: InventoryManagementService?

    public init(preparation: ManagedPackagePreparationService, installer: E6ManagedPackageInstaller,
                jobs: InstallJobOrchestrator, inventory: InventoryManagementService? = nil) {
        self.preparation = preparation; self.installer = installer; self.jobs = jobs; self.inventory = inventory
    }

    /// Prepares replacement artifacts without advancing the InstallJob. The lifecycle workflow
    /// owns the update transition because it must first validate the existing E6 Receipt.
    public func prepareForUpdate(intake: E1InputIntakeResult, analysis: E1PackageAnalysisResult,
                                 injectionDirectory: URL) async throws -> ManagedPackagePreparationOutcome {
        try await preparation.prepare(intake: intake, analysis: analysis, injectionDirectory: injectionDirectory)
    }

    public func prepareLocalPluginDEB(intake: E1InputIntakeResult, evidence: DEBInspectionEvidence,
        extraction: DEBPayloadExtractionResult, injectionDirectory: URL,
        conversionOutcome: DEBConversionRouteOutcome) async throws -> ManagedPackagePreparationOutcome {
        let outcome = try await preparation.prepareLocalPluginDEB(intake: intake, evidence: evidence,
            extraction: extraction, injectionDirectory: injectionDirectory, conversionOutcome: conversionOutcome)
        _ = try await jobs.applyPreparationEventIfNeeded(.routeSelected, to: intake.job.id)
        if outcome.preparedInstall != nil {
            _ = try await jobs.applyPreparationEventIfNeeded(.analysisPrepared, to: intake.job.id)
            _ = try await jobs.applyPreparationEventIfNeeded(.installationPlanned, to: intake.job.id)
        } else if outcome.route == .nonGreenRequired {
            _ = try await jobs.applyPreparationEventIfNeeded(.awaitUserDecision, to: intake.job.id)
        } else {
            _ = try await jobs.apply(.rejected(code: "LOCAL_PLUGIN_DEB_MANAGED_PREPARATION_REJECTED"), to: intake.job.id)
        }
        return outcome
    }

    public func prepareRepositoryPluginDEB(intake: E1InputIntakeResult,
        repositoryPackage: RepositoryPackageRecord, evidence: DEBInspectionEvidence,
        extraction: DEBPayloadExtractionResult, injectionDirectory: URL,
        conversionOutcome: DEBConversionRouteOutcome) async throws -> ManagedPackagePreparationOutcome {
        let outcome = try await preparation.prepareRepositoryPluginDEB(intake: intake,
            repositoryPackage: repositoryPackage, evidence: evidence, extraction: extraction,
            injectionDirectory: injectionDirectory, conversionOutcome: conversionOutcome)
        _ = try await jobs.applyPreparationEventIfNeeded(.routeSelected, to: intake.job.id)
        if outcome.preparedInstall != nil {
            _ = try await jobs.applyPreparationEventIfNeeded(.analysisPrepared, to: intake.job.id)
            _ = try await jobs.applyPreparationEventIfNeeded(.installationPlanned, to: intake.job.id)
        } else if outcome.route == .nonGreenRequired {
            _ = try await jobs.applyPreparationEventIfNeeded(.awaitUserDecision, to: intake.job.id)
        } else {
            _ = try await jobs.apply(.rejected(code: "REMOTE_PLUGIN_DEB_MANAGED_PREPARATION_REJECTED"), to: intake.job.id)
        }
        return outcome
    }

    public func markRepositoryManagedInstallPrepared(jobID: InstallJobID) async throws {
        _ = try await jobs.applyPreparationEventIfNeeded(.routeSelected, to: jobID)
        _ = try await jobs.applyPreparationEventIfNeeded(.analysisPrepared, to: jobID)
        _ = try await jobs.applyPreparationEventIfNeeded(.installationPlanned, to: jobID)
    }

    public func prepare(intake: E1InputIntakeResult, analysis: E1PackageAnalysisResult,
                        injectionDirectory: URL) async throws -> ManagedPackagePreparationOutcome {
        let outcome = try await preparation.prepare(intake: intake, analysis: analysis, injectionDirectory: injectionDirectory)
        _ = try await jobs.applyPreparationEventIfNeeded(.routeSelected, to: intake.job.id)
        if outcome.preparedInstall != nil {
            _ = try await jobs.applyPreparationEventIfNeeded(.analysisPrepared, to: intake.job.id)
            _ = try await jobs.applyPreparationEventIfNeeded(.installationPlanned, to: intake.job.id)
        } else {
            _ = try await jobs.applyPreparationEventIfNeeded(.awaitUserDecision, to: intake.job.id)
        }
        return outcome
    }

    public func cancel(jobID: InstallJobID) async throws {
        _ = try await jobs.apply(.rejected(code: "MANAGED_INSTALL_CANCELLED_BY_USER"), to: jobID)
    }

    public func install(_ prepared: PreparedManagedPackageInstall, jobID: InstallJobID,
                        userConfirmed: Bool) async throws -> ManagedInstallReceipt {
        guard userConfirmed else { throw ManagedPackagePreparationError.userConfirmationRequired }
        guard prepared.plan.jobID == jobID,
              let current = try await jobs.find(jobID), current.operation == .install,
              current.state == .installationPlanned,
              prepared.manifest.managedPackageIdentifier == prepared.record.managedPackageIdentifier,
              prepared.manifest.manifestIdentifier == prepared.record.manifestIdentifier,
              prepared.plan.packageIdentity == prepared.manifest.managedPackageIdentifier else {
            throw E6ManagedPackageInstallError.planMismatch
        }
        do {
            let receipt = try await installer.install(manifest: prepared.manifest, record: prepared.record, plan: prepared.plan) { stage in
                let event: InstallJobEvent
                switch stage {
                case .executionStarted: event = .executionStarted
                case .verificationStarted: event = .verificationStarted
                case .inventoryCommitStarted: event = .inventoryCommitStarted
                case .completed:
                    // Production composition owns the final completion boundary: E8 must
                    // publish its committed inventory snapshot and E9 must refresh its join.
                    if self.inventory != nil { return }
                    event = .completed
                }
                _ = try? await self.jobs.apply(event, to: jobID)
            }
            if let inventory {
                let report: UnifiedInventoryScanReport
                do {
                    report = try await inventory.scanInventory(trigger: .userRefresh)
                } catch {
                    throw ManagedPackageInstallWorkflowError.postInstallInventoryRefreshFailed(
                        receiptIdentifier: receipt.receiptIdentifier,
                        detail: error.localizedDescription)
                }
                guard report.isAuthoritative && report.isComplete else {
                    throw ManagedPackageInstallWorkflowError.postInstallInventoryRefreshFailed(
                        receiptIdentifier: receipt.receiptIdentifier,
                        detail: PackageActionError.inventoryNotAuthoritative.localizedDescription)
                }
                _ = try await jobs.apply(.completed, to: jobID)
            }
            return receipt
        } catch let error as E6ManagedPackageInstallError {
            switch error {
            case .environmentBlocked, .invalidManifest, .planMismatch:
                _ = try? await jobs.apply(.failed(code: "MANAGED_INSTALL_PRECONDITION_FAILED"), to: jobID)
            case .inventoryCommitFailed(_, let rollback) where rollback == "E6 事务回滚成功":
                _ = try? await jobs.apply(.failed(code: "MANAGED_INVENTORY_COMMIT_ROLLED_BACK"), to: jobID)
                _ = try? await jobs.apply(.rolledBack, to: jobID)
            default:
                _ = try? await jobs.apply(.reconciliationRequired(code: "MANAGED_INSTALL_REQUIRES_RECONCILIATION"), to: jobID)
            }
            throw error
        } catch {
            _ = try? await jobs.apply(.reconciliationRequired(code: "MANAGED_INSTALL_REQUIRES_RECONCILIATION"), to: jobID)
            throw error
        }
    }
}

public enum ManagedPackageInstallWorkflowError: Error, LocalizedError, Sendable {
    case postInstallInventoryRefreshFailed(receiptIdentifier: String, detail: String)

    public var errorDescription: String? {
        switch self {
        case let .postInstallInventoryRefreshFailed(receiptIdentifier, detail):
            return "Managed 文件部署与 E6 回执已完成，但安装后库存刷新失败（Receipt：\(receiptIdentifier)）。请不要重复覆盖安装，先刷新库存或导出诊断；底层错误：\(detail)"
        }
    }
}
