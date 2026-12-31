import Foundation


public struct PreparedManagedPackageUpdate: Sendable {
    public let package: ManagedPackageRecord
    public let newRecord: ManagedPackageRecord
    public let manifest: ManagedPackageManifest
    public let plan: E6DeploymentPlan
    public let jobID: InstallJobID
    public init(package: ManagedPackageRecord, newRecord: ManagedPackageRecord, manifest: ManagedPackageManifest, plan: E6DeploymentPlan, jobID: InstallJobID) {
        self.package = package; self.newRecord = newRecord; self.manifest = manifest; self.plan = plan; self.jobID = jobID
    }
}

/// User-confirmed Managed Package lifecycle entry point. E6 restores/removes files from its
/// persisted deployment receipt first; E8 ownership is removed only after E6 succeeds.
public struct ManagedPackageLifecycleWorkflow: Sendable {
    private let lifecycle: E6ManagedPackageLifecycleService
    private let managedPackageRepository: E6ManagedPackageRepositoryCoordinator
    private let inventory: InventoryManagementService
    private let jobs: InstallJobOrchestrator
    private let environmentAdmission: any ManagedPackageEnvironmentAdmissionProviding

    private func requiresPostCommitRecovery(_ error: E6E8ManagedPackageConsistencyError) -> Bool {
        switch error {
        case .rollbackFailed, .sharedProjectionPublicationFailed: return true
        case .projectionCommitFailed, .authoritativeCommitFailed, .authoritativeIdentityConflict: return false
        }
    }

    public init(lifecycle: E6ManagedPackageLifecycleService, managedPackageRepository: E6ManagedPackageRepositoryCoordinator,
                inventory: InventoryManagementService, jobs: InstallJobOrchestrator,
                environmentAdmission: any ManagedPackageEnvironmentAdmissionProviding) {
        self.lifecycle = lifecycle
        self.managedPackageRepository = managedPackageRepository
        self.inventory = inventory
        self.jobs = jobs
        self.environmentAdmission = environmentAdmission
    }

    /// Build a safe update plan from a Green-Path preparation without changing the prepared
    /// Managed identity. Only one-plugin packages with an unchanged destination set are enabled.
    public func prepareUpdate(_ prepared: PreparedManagedPackageInstall, package: ManagedPackageRecord,
                              jobID: InstallJobID) async throws -> PreparedManagedPackageUpdate {
        guard package.state == .installed, package.managedPackageIdentifier.hasPrefix("im.managed."),
              package.pluginIdentifiers.count == 1, prepared.manifest.pluginIdentifiers.count == 1,
              let oldReceipt = try await managedPackageRepository.managedInstallReceipt(packageIdentifier: package.managedPackageIdentifier),
              oldReceipt.isDeploymentVerified, oldReceipt.receiptIdentifier == package.receiptIdentifier,
              oldReceipt.manifestIdentifier == package.manifestIdentifier,
              let deployment = oldReceipt.deploymentReceipt, deployment.transactionID == oldReceipt.transactionIdentifier,
              deployment.completedOperationCount == deployment.artifacts.count, deployment.completedOperationCount > 0 else {
            throw ManagedPackageLifecycleWorkflowError.receiptUnavailable
        }
        let oldHashes = Dictionary(uniqueKeysWithValues: deployment.artifacts.map { ($0.destinationPath, $0.installedSHA256.lowercased()) })
        guard oldHashes.count == deployment.artifacts.count, oldHashes == oldReceipt.verifiedArtifactSHA256 else {
            throw ManagedPackageLifecycleWorkflowError.receiptMismatch
        }
        let preparedComponents = prepared.manifest.components
        let newHashes = Dictionary(uniqueKeysWithValues: preparedComponents.map { ($0.destinationPath, $0.sha256.lowercased()) })
        guard newHashes.count == preparedComponents.count, oldHashes.keys.sorted() == newHashes.keys.sorted(),
              prepared.plan.operations.count == preparedComponents.count else {
            throw ManagedPackageLifecycleWorkflowError.invalidUpdatePlan
        }
        let stablePluginID = package.pluginIdentifiers[0]
        let updatedIdentityDescriptors = prepared.manifest.pluginIdentityDescriptors.map { descriptor in
            ManagedPluginIdentityDescriptor(pluginIdentifier: stablePluginID, displayName: descriptor.displayName,
                productIdentifier: descriptor.productIdentifier, debianPackageIdentifier: descriptor.debianPackageIdentifier,
                productVersion: descriptor.productVersion, architecture: descriptor.architecture, source: descriptor.source,
                versionEvidence: descriptor.versionEvidence, dylibs: descriptor.dylibs, plists: descriptor.plists)
        }
        let manifest = ManagedPackageManifest(managedPackageIdentifier: package.managedPackageIdentifier,
            inputFormat: prepared.manifest.inputFormat, originalFileName: prepared.manifest.originalFileName,
            originalInputSHA256: prepared.manifest.originalInputSHA256,
            sourceE1BatchIdentifier: prepared.manifest.sourceE1BatchIdentifier,
            sourceE1AnalysisDigest: prepared.manifest.sourceE1AnalysisDigest,
            pluginIdentifiers: [stablePluginID],
            associatedBundleIdentifiers: prepared.manifest.associatedBundleIdentifiers,
            components: preparedComponents.map { component in
                ManagedPackageManifestComponent(pluginIdentifier: stablePluginID, sourceRelativePath: component.sourceRelativePath,
                    destinationPath: component.destinationPath, componentKind: component.componentKind, sha256: component.sha256)
            }, pluginIdentityDescriptors: updatedIdentityDescriptors)
        let operations = prepared.plan.operations.map { operation in
            E6FileOperation(absoluteVerifiedDestination: operation.destinationPath, artifactReference: operation.artifactReference,
                expectedSHA256: operation.expectedSHA256, operationKind: .replaceExisting,
                expectedCurrentSHA256: oldHashes[operation.destinationPath])
        }
        guard operations.allSatisfy({ $0.expectedCurrentSHA256 != nil }),
              Set(operations.map(\.destinationPath)).count == operations.count else {
            throw ManagedPackageLifecycleWorkflowError.invalidUpdatePlan
        }
        let plan = E6DeploymentPlan(jobID: jobID, packageIdentity: package.managedPackageIdentifier, operations: operations,
            pluginIdentityDescriptors: updatedIdentityDescriptors)
        let record = ManagedPackageRecord(managedPackageIdentifier: package.managedPackageIdentifier,
            displayName: prepared.record.displayName, version: prepared.record.version, architecture: prepared.record.architecture,
            description: prepared.record.description, author: prepared.record.author, maintainer: prepared.record.maintainer, homepage: prepared.record.homepage,
            iconPath: prepared.record.iconPath, originalFileName: prepared.manifest.originalFileName,
            originalInputSHA256: prepared.manifest.originalInputSHA256,
            sourceE1BatchIdentifier: manifest.sourceE1BatchIdentifier, sourceE1AnalysisDigest: manifest.sourceE1AnalysisDigest, inputFormat: manifest.inputFormat,
            manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: UUID().uuidString.lowercased(),
            pluginIdentifiers: package.pluginIdentifiers, pluginIdentityDescriptors: updatedIdentityDescriptors,
            state: .installed, installedAt: package.installedAt, updatedAt: .now)
        return PreparedManagedPackageUpdate(package: package, newRecord: record, manifest: manifest, plan: plan, jobID: jobID)
    }

    /// Compare-and-swap Managed update. The current implementation deliberately requires an
    /// unchanged component path set and stable Plugin identities; additions/removals need a
    /// separately journaled delete/create transaction and are rejected rather than guessed.
    @discardableResult
    public func update(package: ManagedPackageRecord, newRecord: ManagedPackageRecord,
                       manifest: ManagedPackageManifest, plan: E6DeploymentPlan, jobID: InstallJobID,
                       userConfirmed: Bool) async throws -> InstallJob {
        guard userConfirmed else { throw ManagedPackageLifecycleWorkflowError.confirmationRequired }
        guard package.state == .installed, newRecord.state == .installed,
              package.managedPackageIdentifier == newRecord.managedPackageIdentifier,
              package.managedPackageIdentifier == manifest.managedPackageIdentifier,
              package.managedPackageIdentifier.hasPrefix("im.managed."),
              package.pluginIdentifiers == newRecord.pluginIdentifiers,
              package.pluginIdentifiers == manifest.pluginIdentifiers,
              newRecord.manifestIdentifier == manifest.manifestIdentifier,
              newRecord.pluginIdentityDescriptors == manifest.pluginIdentityDescriptors,
              plan.pluginIdentityDescriptors == manifest.pluginIdentityDescriptors,
              (manifest.pluginIdentityDescriptors.isEmpty || Set(manifest.pluginIdentityDescriptors.map(\.pluginIdentifier)) == Set(manifest.pluginIdentifiers)),
              plan.packageIdentity == package.managedPackageIdentifier, plan.jobID == jobID,
              plan.operations.count == manifest.components.count else {
            throw ManagedPackageLifecycleWorkflowError.invalidUpdatePlan
        }
        guard let oldReceipt = try await managedPackageRepository.managedInstallReceipt(packageIdentifier: package.managedPackageIdentifier),
              oldReceipt.isDeploymentVerified, oldReceipt.receiptIdentifier == package.receiptIdentifier,
              oldReceipt.manifestIdentifier == package.manifestIdentifier,
              let oldDeployment = oldReceipt.deploymentReceipt,
              oldDeployment.transactionID == oldReceipt.transactionIdentifier,
              oldDeployment.completedOperationCount == oldDeployment.artifacts.count,
              oldDeployment.completedOperationCount > 0 else {
            throw ManagedPackageLifecycleWorkflowError.receiptUnavailable
        }
        let oldHashes = Dictionary(uniqueKeysWithValues: oldDeployment.artifacts.map { ($0.destinationPath, $0.installedSHA256.lowercased()) })
        let newHashes = Dictionary(uniqueKeysWithValues: manifest.components.map { ($0.destinationPath, $0.sha256.lowercased()) })
        guard oldHashes.count == oldDeployment.artifacts.count, oldHashes == oldReceipt.verifiedArtifactSHA256,
              oldHashes.keys.sorted() == newHashes.keys.sorted(),
              Set(plan.operations.map(\.destinationPath)).count == plan.operations.count,
              plan.operations.map(\.destinationPath).sorted() == newHashes.keys.sorted(),
              plan.operations.allSatisfy({ operation in
                  operation.operationKind == .replaceExisting &&
                  operation.expectedCurrentSHA256?.lowercased() == oldHashes[operation.destinationPath] &&
                  operation.expectedSHA256.lowercased() == newHashes[operation.destinationPath]
              }) else { throw ManagedPackageLifecycleWorkflowError.invalidUpdatePlan }

        guard let job = try await jobs.find(jobID), job.operation == .update || job.operation == .reinstall else {
            throw ManagedPackageLifecycleWorkflowError.updateJobUnavailable
        }
        switch await environmentAdmission.managedPackageInstallationAdmission() {
        case .allowed: break
        case .blocked(let reasons): throw ManagedPackageLifecycleWorkflowError.environmentBlocked(reasons)
        }
        var oldDeploymentRestored = false
        do {
            var currentJob = try await jobs.find(job.id) ?? job
            if currentJob.state == .accepted { currentJob = try await jobs.apply(.inputIdentified, to: job.id) }
            if currentJob.state == .inputIdentified { currentJob = try await jobs.apply(.packageClassified, to: job.id) }
            if currentJob.state == .packageClassified { currentJob = try await jobs.apply(.routeSelected, to: job.id) }
            if currentJob.state == .routeSelected { currentJob = try await jobs.apply(.installationPlanned, to: job.id) }
            guard currentJob.state == .installationPlanned else { throw ManagedPackageLifecycleWorkflowError.updateJobUnavailable }
            _ = try await jobs.apply(.executionStarted, to: job.id)
            let deployment = try await lifecycle.update(packageIdentifier: package.managedPackageIdentifier, plan: plan)
            let verified = Dictionary(uniqueKeysWithValues: deployment.artifacts.map { ($0.destinationPath, $0.installedSHA256.lowercased()) })
            guard deployment.transactionID == plan.jobID.rawValue,
                  deployment.completedOperationCount == manifest.components.count, verified == newHashes else {
                do { try await lifecycle.rollback(deployment, packageIdentifier: package.managedPackageIdentifier); oldDeploymentRestored = true }
                catch { throw ManagedPackageLifecycleWorkflowError.rollbackRequired(error.localizedDescription) }
                throw ManagedPackageLifecycleWorkflowError.newReceiptMismatch
            }
            let receipt = ManagedInstallReceipt(receiptIdentifier: newRecord.receiptIdentifier,
                manifestIdentifier: manifest.manifestIdentifier, transactionIdentifier: deployment.transactionID,
                verifiedArtifactSHA256: verified, isDeploymentVerified: true, deploymentReceipt: deployment)
            _ = try await jobs.apply(.verificationStarted, to: job.id)
            _ = try await jobs.apply(.inventoryCommitStarted, to: job.id)
            do {
                try await managedPackageRepository.replaceManagedPackage(newRecord, manifest: manifest, receipt: receipt,
                    expectedPreviousReceiptIdentifier: oldReceipt.receiptIdentifier)
            } catch {
                if let consistency = error as? E6E8ManagedPackageConsistencyError,
                   requiresPostCommitRecovery(consistency) {
                    // E6/E8 or the shared projection crossed a commit boundary. Do not mutate
                    // the verified deployment; retain the journal and require evidence-based recovery.
                    try await lifecycle.markRepositoryReconciliationRequired(transactionID: deployment.transactionID,
                        packageIdentifier: package.managedPackageIdentifier, diagnostic: error.localizedDescription)
                    _ = try? await jobs.apply(.reconciliationRequired(code: "E6_E8_REPOSITORY_COMPENSATION_FAILED"), to: job.id)
                    throw ManagedPackageLifecycleWorkflowError.inventoryNeedsReconciliation
                }
                do { try await lifecycle.rollback(deployment, packageIdentifier: package.managedPackageIdentifier); oldDeploymentRestored = true }
                catch { throw ManagedPackageLifecycleWorkflowError.rollbackRequired(error.localizedDescription) }
                throw ManagedPackageLifecycleWorkflowError.inventoryUpdateFailed(error.localizedDescription)
            }
            do {
                try await lifecycle.markInventoryCommitted(transactionID: deployment.transactionID,
                    packageIdentifier: package.managedPackageIdentifier)
            } catch {
                _ = try? await jobs.apply(.reconciliationRequired(code: "E6_JOURNAL_ACK_REQUIRES_RECONCILIATION"), to: job.id)
                throw ManagedPackageLifecycleWorkflowError.inventoryNeedsReconciliation
            }
            let report = try await inventory.scanInventory()
            guard report.isAuthoritative && report.isComplete else {
                _ = try? await jobs.apply(.reconciliationRequired(code: "MANAGED_UPDATE_INVENTORY_RECONCILIATION"), to: job.id)
                throw ManagedPackageLifecycleWorkflowError.inventoryNeedsReconciliation
            }
            _ = try await jobs.apply(.completed, to: job.id)
            return try await jobs.find(job.id) ?? job
        } catch {
            let current = try? await jobs.find(job.id)
            if let current, current.state != .completed, current.state != .failed, current.state != .needsReconciliation {
                if oldDeploymentRestored {
                    _ = try? await jobs.apply(.failed(code: "MANAGED_UPDATE_ROLLED_BACK"), to: job.id)
                    _ = try? await jobs.apply(.rolledBack, to: job.id)
                } else {
                    _ = try? await jobs.apply(.reconciliationRequired(code: "MANAGED_UPDATE_REQUIRES_RECONCILIATION"), to: job.id)
                }
            }
            throw error
        }
    }


    @discardableResult
    public func uninstall(package: ManagedPackageRecord, userConfirmed: Bool) async throws -> InstallJob {
        guard userConfirmed else { throw ManagedPackageLifecycleWorkflowError.confirmationRequired }
        guard package.state == .installed else { throw ManagedPackageLifecycleWorkflowError.packageNotHealthy }
        guard package.managedPackageIdentifier.hasPrefix("im.managed.") else {
            throw ManagedPackageLifecycleWorkflowError.invalidIdentity
        }
        guard let storedReceipt = try await managedPackageRepository.managedInstallReceipt(packageIdentifier: package.managedPackageIdentifier),
              storedReceipt.isDeploymentVerified,
              storedReceipt.manifestIdentifier == package.manifestIdentifier,
              storedReceipt.receiptIdentifier == package.receiptIdentifier,
              let deploymentReceipt = storedReceipt.deploymentReceipt,
              deploymentReceipt.transactionID == storedReceipt.transactionIdentifier,
              deploymentReceipt.completedOperationCount == deploymentReceipt.artifacts.count,
              deploymentReceipt.completedOperationCount > 0 else {
            throw ManagedPackageLifecycleWorkflowError.receiptUnavailable
        }
        let expected = Dictionary(uniqueKeysWithValues: deploymentReceipt.artifacts.map { ($0.destinationPath, $0.installedSHA256.lowercased()) })
        guard expected == storedReceipt.verifiedArtifactSHA256,
              expected.count == deploymentReceipt.artifacts.count else {
            throw ManagedPackageLifecycleWorkflowError.receiptMismatch
        }

        let job = try await jobs.create(operation: .uninstall)
        do {
            _ = try await jobs.apply(.inputIdentified, to: job.id)
            _ = try await jobs.apply(.packageClassified, to: job.id)
            _ = try await jobs.apply(.routeSelected, to: job.id)
            _ = try await jobs.apply(.installationPlanned, to: job.id)
            _ = try await jobs.apply(.executionStarted, to: job.id)
            try await lifecycle.uninstall(packageIdentifier: package.managedPackageIdentifier,
                                          installedReceipt: deploymentReceipt, jobID: job.id)
            _ = try await jobs.apply(.verificationStarted, to: job.id)
            try await managedPackageRepository.removeManagedPackage(packageIdentifier: package.managedPackageIdentifier)
            _ = try await jobs.apply(.inventoryCommitStarted, to: job.id)
            try await lifecycle.markInventoryCommitted(transactionID: job.id.rawValue,
                packageIdentifier: package.managedPackageIdentifier)
            let report = try await inventory.scanInventory()
            guard report.isAuthoritative && report.isComplete else { throw ManagedPackageLifecycleWorkflowError.inventoryNeedsReconciliation }
            _ = try await jobs.apply(.completed, to: job.id)
            return try await jobs.find(job.id) ?? job
        } catch {
            let current = try? await jobs.find(job.id)
            if let current, current.state != .completed, current.state != .failed, current.state != .needsReconciliation {
                _ = try? await jobs.apply(.reconciliationRequired(code: "MANAGED_UNINSTALL_REQUIRES_RECONCILIATION"), to: job.id)
            }
            throw error
        }
    }
}

public enum ManagedPackageLifecycleWorkflowError: Error, LocalizedError, Equatable {
    case confirmationRequired, invalidIdentity, packageNotHealthy, receiptUnavailable, receiptMismatch
    case inventoryNeedsReconciliation, invalidUpdatePlan, newReceiptMismatch, updateJobUnavailable
    case inventoryUpdateFailed(String), rollbackRequired(String), environmentBlocked([String])
    public var errorDescription: String? {
        switch self {
        case .confirmationRequired: return "Managed Package 卸载必须经过用户明确确认。"
        case .invalidIdentity: return "Managed Package 身份不可信，拒绝卸载。"
        case .packageNotHealthy: return "Managed Package 当前不是完整安装状态，必须先对账。"
        case .receiptUnavailable: return "缺少完整持久化 E6 部署回执；为避免误删文件，拒绝卸载。请先完成库存/文件对账。"
        case .receiptMismatch: return "E6 部署回执与 E8 Receipt 摘要不一致，拒绝卸载。"
        case .inventoryNeedsReconciliation: return "E6 文件回滚已完成，但 E8 库存扫描不完整；任务进入待对账状态。"
        case .invalidUpdatePlan: return "Managed 更新必须保持 Package/Plugin 身份及组件路径集合，并对每个旧文件执行 SHA-256 compare-and-swap 替换。"
        case .newReceiptMismatch: return "E6 新部署回执与更新 Manifest 不一致，拒绝提交 E8。"
        case .updateJobUnavailable: return "Managed 更新必须使用已持久化的 InstallJob，并且 E6 DeploymentPlan 必须使用同一任务 ID。"
        case .inventoryUpdateFailed(let reason): return "E8 原子更新失败，旧 Receipt 保留；E6 已尝试恢复旧文件：\(reason)"
        case .rollbackRequired(let reason): return "Managed 更新回滚失败，必须进入文件系统与库存对账：\(reason)"
        case .environmentBlocked(let reasons): return "E7 阻止 Managed Package 更新：" + reasons.joined(separator: "；")
        }
    }
}
