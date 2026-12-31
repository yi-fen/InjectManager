import Foundation

/// Read-only evidence collected from the filesystem. The verifier never mutates files, receipts,
/// inventory rows or InstallJobs; ambiguous states must be resolved by an explicit workflow.
public protocol ManagedDeploymentFileEvidenceProviding: Sendable {
    func sha256ByDestination(paths: [String]) async throws -> [String: String]
}

public enum CrossStoreReconciliationOutcome: String, Codable, Sendable {
    case committedConsistent
    case preCommitConsistent
    case filesystemMatchesNewButInventoryDoesNot
    case filesystemMatchesNewButIdentityAbsent
    case filesystemRestoredButIdentityPresent
    case partialUninstallRollback
    case inventoryMatchesNewButFilesystemDoesNot
    case mixedOrMissingFilesystemEvidence
    case identityOrReceiptMismatch
    case insufficientEvidence
}

public struct CrossStoreReconciliationReport: Codable, Equatable, Sendable {
    public let journalID: String
    public let packageIdentifier: String
    public let outcome: CrossStoreReconciliationOutcome
    public let checkedPathCount: Int
    public let mismatchedPaths: [String]
    public let diagnostic: String
}

public struct CrossStoreReconciliationVerifier: Sendable {
    private let files: any ManagedDeploymentFileEvidenceProviding
    public init(files: any ManagedDeploymentFileEvidenceProviding) { self.files = files }

    public func verify(journal: E6LifecycleJournalEntry, package: ManagedPackageRecord?,
                       manifest: ManagedPackageManifest?, inventoryReceipt: ManagedInstallReceipt?) async throws -> CrossStoreReconciliationReport {
        guard journal.operation == .update,
              journal.state == .inventoryCommitPending || journal.state == .reconciliationRequired,
              let deployment = journal.deploymentReceipt,
              deployment.transactionID == journal.journalID,
              deployment.completedOperationCount > 0,
              deployment.completedOperationCount == deployment.artifacts.count,
              !deployment.artifacts.isEmpty,
              let plan = journal.deploymentPlan,
              plan.jobID.rawValue == journal.journalID,
              plan.packageIdentity == journal.packageIdentifier,
              plan.operations.count == deployment.artifacts.count else {
            return report(journal, .insufficientEvidence, 0, [], "缺少完整且可关联的 E6 更新回执/持久化计划；不执行自动恢复。")
        }
        guard let package, package.managedPackageIdentifier == journal.packageIdentifier,
              package.managedPackageIdentifier.hasPrefix("im.managed."),
              let manifest, manifest.managedPackageIdentifier == package.managedPackageIdentifier,
              manifest.manifestIdentifier == package.manifestIdentifier,
              manifest.pluginIdentifiers == package.pluginIdentifiers,
              let inventoryReceipt, inventoryReceipt.isDeploymentVerified,
              inventoryReceipt.manifestIdentifier == manifest.manifestIdentifier,
              inventoryReceipt.receiptIdentifier == package.receiptIdentifier,
              let inventoryDeployment = inventoryReceipt.deploymentReceipt,
              inventoryDeployment.transactionID == inventoryReceipt.transactionIdentifier,
              inventoryDeployment.completedOperationCount == inventoryDeployment.artifacts.count,
              inventoryDeployment.completedOperationCount > 0 else {
            return report(journal, .identityOrReceiptMismatch, deployment.artifacts.count, [], "E8 Package 身份或完整历史 E6 Receipt 不完整/不匹配。")
        }

        let paths = deployment.artifacts.map(\.destinationPath)
        let inventoryPaths = inventoryDeployment.artifacts.map(\.destinationPath)
        let planPaths = plan.operations.map(\.destinationPath)
        let manifestPaths = manifest.components.map(\.destinationPath)
        // Validate uniqueness before Dictionary(uniqueKeysWithValues:): malformed persisted
        // evidence must become a reconciliation result, never a process-terminating trap.
        guard Set(paths).count == paths.count, Set(inventoryPaths).count == inventoryPaths.count,
              Set(planPaths).count == planPaths.count, Set(manifestPaths).count == manifestPaths.count else {
            return report(journal, .identityOrReceiptMismatch, paths.count, paths, "E6/E8 持久化证据包含重复目标路径。")
        }
        let newHashes = Dictionary(uniqueKeysWithValues: deployment.artifacts.map { ($0.destinationPath, $0.installedSHA256.lowercased()) })
        let oldHashes = Dictionary(uniqueKeysWithValues: deployment.artifacts.compactMap { artifact in
            artifact.previousSHA256.map { (artifact.destinationPath, $0.lowercased()) }
        })
        let manifestHashes = Dictionary(uniqueKeysWithValues: manifest.components.map { ($0.destinationPath, $0.sha256.lowercased()) })
        let inventoryHashes = inventoryReceipt.verifiedArtifactSHA256.mapValues { $0.lowercased() }
        let inventoryDeploymentHashes = Dictionary(uniqueKeysWithValues: inventoryDeployment.artifacts.map { ($0.destinationPath, $0.installedSHA256.lowercased()) })
        let planByPath = Dictionary(uniqueKeysWithValues: plan.operations.map { ($0.destinationPath, $0) })
        guard newHashes.count == paths.count,
              manifestHashes.count == manifest.components.count,
              manifestHashes.count == paths.count, Set(manifestHashes.keys) == Set(paths),
              inventoryHashes.count == inventoryReceipt.verifiedArtifactSHA256.count,
              inventoryDeploymentHashes.count == inventoryDeployment.artifacts.count,
              planByPath.count == plan.operations.count, Set(planByPath.keys) == Set(paths),
              deployment.artifacts.allSatisfy({ artifact in
                  let hashOK = artifact.installedSHA256.count == 64 && artifact.installedSHA256.allSatisfy(\.isHexDigit)
                  let oldOK = artifact.previousSHA256.map { $0.count == 64 && $0.allSatisfy(\.isHexDigit) } ?? true
                  guard let operation = planByPath[artifact.destinationPath] else { return false }
                  return hashOK && oldOK && operation.operationKind == .replaceExisting &&
                      operation.expectedSHA256.lowercased() == artifact.installedSHA256.lowercased() &&
                      operation.expectedCurrentSHA256?.lowercased() == artifact.previousSHA256?.lowercased()
              }),
              inventoryDeploymentHashes == inventoryHashes,
              inventoryDeployment.completedOperationCount == inventoryHashes.count else {
            return report(journal, .identityOrReceiptMismatch, paths.count, paths, "E6 计划/回执或 E8 Receipt 内部摘要、路径集合不一致。")
        }

        let observed = try await files.sha256ByDestination(paths: paths)
        guard observed.count == paths.count, paths.allSatisfy({ observed[$0] != nil }) else {
            let missing = paths.filter { observed[$0] == nil }
            return report(journal, .mixedOrMissingFilesystemEvidence, paths.count, missing, "实际文件摘要缺失；禁止自动回滚、提交或重放。")
        }
        let manifestIsNew = manifestHashes == newHashes
        let manifestIsOld = oldHashes.count == paths.count && manifestHashes == oldHashes
        let filesystemIsNew = paths.allSatisfy { observed[$0]?.lowercased() == newHashes[$0] }
        let filesystemIsOld = oldHashes.count == paths.count && paths.allSatisfy { observed[$0]?.lowercased() == oldHashes[$0] }
        let inventoryIsNew = manifestIsNew && inventoryReceipt.transactionIdentifier == deployment.transactionID &&
            inventoryReceipt.deploymentReceipt == deployment && inventoryHashes == newHashes
        let inventoryIsOld = manifestIsOld && inventoryReceipt.transactionIdentifier != deployment.transactionID &&
            inventoryDeployment.transactionID == inventoryReceipt.transactionIdentifier && inventoryHashes == oldHashes

        if filesystemIsNew && inventoryIsNew {
            return report(journal, .committedConsistent, paths.count, [], "E6 文件、E8 Manifest/Receipt 与交易 ID 一致；可安全确认提交状态。")
        }
        if filesystemIsOld && inventoryIsOld {
            return report(journal, .preCommitConsistent, paths.count, [], "文件与 E8 均保持旧版本，且旧 Receipt 保留完整 E6 部署证据；新更新尚未形成可见提交。")
        }
        if filesystemIsNew && inventoryIsOld {
            return report(journal, .filesystemMatchesNewButInventoryDoesNot, paths.count, [], "文件为新版本而 E8 仍为旧 Receipt；需要受控恢复决策，禁止自动操作。")
        }
        if filesystemIsOld && inventoryIsNew {
            return report(journal, .inventoryMatchesNewButFilesystemDoesNot, paths.count, [], "E8 已记录新版本但文件不是新版本；可能发生回滚/外部修改，禁止自动操作。")
        }
        let mismatches = paths.filter { observed[$0]?.lowercased() != newHashes[$0] && observed[$0]?.lowercased() != oldHashes[$0] }
        return report(journal, .mixedOrMissingFilesystemEvidence, paths.count, mismatches, "文件集合处于混合状态或与新旧 Receipt 均不匹配；必须人工对账。")
    }

    /// Verifies an interrupted first install. It accepts only two stable states: the complete
    /// new deployment plus matching E6/E8 records, or the untouched pre-install filesystem with
    /// no Managed identity. Partial/mixed states remain unresolved.
    public func verifyInstall(journal: E6LifecycleJournalEntry, package: ManagedPackageRecord?,
        manifest: ManagedPackageManifest?, inventoryReceipt: ManagedInstallReceipt?) async throws -> CrossStoreReconciliationReport {
        guard journal.operation == .install,
              journal.state == .inventoryCommitPending || journal.state == .reconciliationRequired,
              let plan = journal.deploymentPlan, plan.jobID.rawValue == journal.journalID,
              plan.packageIdentity == journal.packageIdentifier,
              !plan.operations.isEmpty,
              plan.operations.allSatisfy({
                  $0.operationKind == .install && $0.expectedSHA256.count == 64 && $0.expectedSHA256.allSatisfy(\.isHexDigit)
              }),
              Set(plan.operations.map(\.destinationPath)).count == plan.operations.count else {
            return report(journal, .insufficientEvidence, 0, [], "Install Journal 缺少与 InstallJob 绑定的完整安装计划。")
        }
        let paths = plan.operations.map(\.destinationPath)
        let planHashes = Dictionary(uniqueKeysWithValues: plan.operations.map { ($0.destinationPath, $0.expectedSHA256.lowercased()) })
        let deployment = journal.deploymentReceipt
        if let deployment {
            guard deployment.transactionID == plan.jobID.rawValue,
                  deployment.completedOperationCount > 0,
                  deployment.completedOperationCount == deployment.artifacts.count,
                  deployment.artifacts.count == plan.operations.count,
                  Set(deployment.artifacts.map(\.destinationPath)) == Set(paths),
                  deployment.artifacts.allSatisfy({ planHashes[$0.destinationPath] == $0.installedSHA256.lowercased() }) else {
                return report(journal, .identityOrReceiptMismatch, paths.count, [], "Install 部署回执与持久化计划不一致。")
            }
        }
        let observed = try await files.sha256ByDestination(paths: paths)
        let filesystemNew = paths.allSatisfy { observed[$0]?.lowercased() == planHashes[$0] }
        let filesystemOld = paths.allSatisfy { observed[$0] == nil }
        let identityValid = deployment != nil &&
            package?.managedPackageIdentifier == journal.packageIdentifier &&
            package?.state == .installed &&
            manifest?.managedPackageIdentifier == journal.packageIdentifier &&
            package?.pluginIdentifiers == manifest?.pluginIdentifiers &&
            package?.pluginIdentityDescriptors == manifest?.pluginIdentityDescriptors &&
            inventoryReceipt?.isDeploymentVerified == true &&
            inventoryReceipt?.transactionIdentifier == deployment?.transactionID &&
            inventoryReceipt?.deploymentReceipt == deployment &&
            inventoryReceipt?.verifiedArtifactSHA256 == planHashes &&
            inventoryReceipt?.identitySnapshotSHA256 == ManagedPluginIdentityDigest.sha256(manifest?.pluginIdentityDescriptors ?? []) &&
            manifest?.components.map(\.destinationPath).sorted() == paths.sorted() &&
            manifest?.components.count == paths.count &&
            manifest?.components.allSatisfy { planHashes[$0.destinationPath] == $0.sha256.lowercased() } == true &&
            package?.manifestIdentifier == manifest?.manifestIdentifier &&
            package?.receiptIdentifier == inventoryReceipt?.receiptIdentifier
        let identityAbsent = package == nil && manifest == nil && inventoryReceipt == nil
        let journalRegistrationIntentValid = journal.managedPackageRecord?.managedPackageIdentifier == journal.packageIdentifier &&
            journal.managedPackageRecord?.state == .installed &&
            journal.managedPackageManifest?.managedPackageIdentifier == journal.packageIdentifier &&
            journal.managedPackageRecord?.manifestIdentifier == journal.managedPackageManifest?.manifestIdentifier &&
            journal.managedPackageRecord?.receiptIdentifier == journal.managedInstallReceipt?.receiptIdentifier &&
            journal.managedPackageRecord?.pluginIdentifiers == journal.managedPackageManifest?.pluginIdentifiers &&
            journal.managedPackageRecord?.pluginIdentityDescriptors == journal.managedPackageManifest?.pluginIdentityDescriptors &&
            journal.managedInstallReceipt?.transactionIdentifier == deployment?.transactionID &&
            journal.managedInstallReceipt?.deploymentReceipt == deployment &&
            journal.managedInstallReceipt?.verifiedArtifactSHA256 == planHashes &&
            journal.managedInstallReceipt?.identitySnapshotSHA256 == ManagedPluginIdentityDigest.sha256(journal.managedPackageManifest?.pluginIdentityDescriptors ?? []) &&
            journal.managedPackageManifest?.components.map(\.destinationPath).sorted() == paths.sorted() &&
            journal.managedPackageManifest?.components.count == paths.count &&
            journal.managedPackageManifest?.components.allSatisfy { planHashes[$0.destinationPath] == $0.sha256.lowercased() } == true
        if filesystemNew && identityValid {
            return report(journal, .committedConsistent, paths.count, [], "Install 文件、E6 Manifest/Receipt 与 E8 身份一致。")
        }
        if filesystemNew && identityAbsent && journalRegistrationIntentValid {
            return report(journal, .filesystemMatchesNewButIdentityAbsent, paths.count, [], "E6 文件完整匹配，但 E6/E8 Managed 身份尚未登记；Journal 保存了完整注册意图，可在用户明确确认后补齐登记。")
        }
        if filesystemOld && identityAbsent {
            return report(journal, .preCommitConsistent, paths.count, [], "Install 尚未产生可见文件或 Managed 身份变更；可确认安装前状态。")
        }
        return report(journal, .mixedOrMissingFilesystemEvidence, paths.count,
            paths.filter { observed[$0]?.lowercased() != planHashes[$0] },
            "Install 文件与 E6/E8 证据处于混合状态；禁止自动回滚、提交或重放。")
    }

    /// Verifies an uninstall without replaying rollback. A completed uninstall means every
    /// destination matches its pre-install backup (or is absent when no prior file existed)
    /// and E6/E8 no longer expose the Managed identity. A pre-commit state requires the
    /// installed bytes and the complete E6/E8 identity to remain intact.
    public func verifyUninstall(journal: E6LifecycleJournalEntry, package: ManagedPackageRecord?,
        manifest: ManagedPackageManifest?, inventoryReceipt: ManagedInstallReceipt?) async throws -> CrossStoreReconciliationReport {
        guard journal.operation == .uninstall,
              journal.state == .inventoryCommitPending || journal.state == .reconciliationRequired || journal.state == .rollbackRequired,
              let installed = journal.deploymentReceipt,
              installed.completedOperationCount > 0,
              installed.completedOperationCount == installed.artifacts.count,
              Set(installed.artifacts.map(\.destinationPath)).count == installed.artifacts.count,
              let checkpoints = journal.fileCheckpoints,
              checkpoints.count == installed.artifacts.count,
              Set(checkpoints.map(\.destinationPath)).count == checkpoints.count,
              Set(checkpoints.map(\.destinationPath)) == Set(installed.artifacts.map(\.destinationPath)),
              installed.artifacts.allSatisfy({ artifact in
                  artifact.installedSHA256.count == 64 && artifact.installedSHA256.allSatisfy(\.isHexDigit) &&
                  (artifact.previousSHA256.map { $0.count == 64 && $0.allSatisfy(\.isHexDigit) } ?? (artifact.backupPath == nil)) &&
                  ((artifact.previousSHA256 == nil) == (artifact.backupPath == nil))
              }),
              checkpoints.allSatisfy({ checkpoint in
                  guard let artifact = installed.artifacts.first(where: { $0.destinationPath == checkpoint.destinationPath }) else { return false }
                  return checkpoint.expectedSHA256.caseInsensitiveCompare(artifact.installedSHA256) == .orderedSame &&
                      checkpoint.backupPath == artifact.backupPath &&
                      checkpoint.previousSHA256?.lowercased() == artifact.previousSHA256?.lowercased() &&
                      checkpoint.operationKind == .replaceExisting
              }) else {
            return report(journal, .insufficientEvidence, 0, [], "卸载 Journal 缺少完整安装 Receipt 或逐文件反向检查点。")
        }
        let paths = installed.artifacts.map(\.destinationPath)
        let observed = try await files.sha256ByDestination(paths: paths)
        let installedHashes = Dictionary(uniqueKeysWithValues: installed.artifacts.map { ($0.destinationPath, $0.installedSHA256.lowercased()) })
        let previousHashes = Dictionary(uniqueKeysWithValues: installed.artifacts.compactMap { artifact in
            artifact.previousSHA256.map { (artifact.destinationPath, $0.lowercased()) }
        })
        let unknownPaths = paths.filter { path in
            guard let digest = observed[path]?.lowercased() else { return previousHashes[path] != nil }
            return digest != installedHashes[path] && digest != previousHashes[path]
        }
        guard unknownPaths.isEmpty else {
            return report(journal, .mixedOrMissingFilesystemEvidence, paths.count, unknownPaths,
                "存在不匹配安装前/安装后可信摘要的文件，禁止继续回滚或覆盖。")
        }
        let installedOnDisk = paths.allSatisfy { observed[$0]?.lowercased() == installedHashes[$0] }
        let restoredOnDisk = paths.allSatisfy { path in
            if let previous = previousHashes[path] { return observed[path]?.lowercased() == previous }
            return observed[path] == nil
        }
        let identityPresent = package != nil && manifest != nil && inventoryReceipt != nil &&
            package?.managedPackageIdentifier == journal.packageIdentifier &&
            package?.state != .uninstalled &&
            manifest?.managedPackageIdentifier == journal.packageIdentifier &&
            manifest?.manifestIdentifier == package?.manifestIdentifier &&
            manifest?.pluginIdentifiers == package?.pluginIdentifiers &&
            manifest?.pluginIdentityDescriptors == package?.pluginIdentityDescriptors &&
            manifest?.components.map(\.destinationPath).sorted() == paths.sorted() &&
            manifest?.components.count == paths.count &&
            manifest?.components.allSatisfy { installedHashes[$0.destinationPath] == $0.sha256.lowercased() } == true &&
            inventoryReceipt?.manifestIdentifier == manifest?.manifestIdentifier &&
            inventoryReceipt?.receiptIdentifier == package?.receiptIdentifier &&
            inventoryReceipt?.deploymentReceipt == installed &&
            inventoryReceipt?.transactionIdentifier == installed.transactionID &&
            inventoryReceipt?.verifiedArtifactSHA256 == installedHashes &&
            inventoryReceipt?.identitySnapshotSHA256 == ManagedPluginIdentityDigest.sha256(manifest?.pluginIdentityDescriptors ?? []) &&
            inventoryReceipt?.isDeploymentVerified == true
        let identityHealthy = identityPresent && package?.state == .installed
        let identityAbsent = package == nil && manifest == nil && inventoryReceipt == nil
        if restoredOnDisk && identityAbsent {
            return report(journal, .committedConsistent, paths.count, [], "卸载后的文件系统与安装前备份/缺失状态一致，E6/E8 Managed 身份均已删除。")
        }
        if restoredOnDisk && identityPresent {
            return report(journal, .filesystemRestoredButIdentityPresent, paths.count, [], "文件已恢复到安装前状态，但 E6 权威 Managed 身份仍存在；可在用户明确确认后重试 E6/E8 身份删除。")
        }
        if installedOnDisk && identityHealthy {
            return report(journal, .preCommitConsistent, paths.count, [], "卸载尚未产生可见变更：安装文件与 E6/E8 原始身份仍一致。")
        }
        let restoredCount = paths.filter { path in
            if let previous = previousHashes[path] { return observed[path]?.lowercased() == previous }
            return observed[path] == nil
        }.count
        let stillInstalledCount = paths.filter { observed[$0]?.lowercased() == installedHashes[$0] }.count
        if restoredCount > 0 && stillInstalledCount > 0 && identityPresent {
            return report(journal, .partialUninstallRollback, paths.count, [],
                "卸载回滚处于部分完成状态；所有目标均精确匹配安装前或安装后摘要，且 E6/E8 身份仍可核对。仅允许用户确认后幂等续做剩余回滚。")
        }
        return report(journal, .mixedOrMissingFilesystemEvidence, paths.count, [],
            "卸载文件状态或 E6/E8 身份处于混合状态；禁止自动操作。")
    }

    private func report(_ journal: E6LifecycleJournalEntry, _ outcome: CrossStoreReconciliationOutcome,
                        _ count: Int, _ paths: [String], _ diagnostic: String) -> CrossStoreReconciliationReport {
        CrossStoreReconciliationReport(journalID: journal.journalID, packageIdentifier: journal.packageIdentifier,
            outcome: outcome, checkedPathCount: count, mismatchedPaths: paths.sorted(), diagnostic: diagnostic)
    }
}
