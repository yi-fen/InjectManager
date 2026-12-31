import Foundation

/// Lifecycle coordinator for update/uninstall/restore. All mutations still pass through E6's writer.
/// Uninstall is receipt-based rollback; it refuses if deployed bytes have changed since installation.
public struct E6ManagedPackageLifecycleService: Sendable {
    private let deployment: E6PackageDeploymentService
    private let journal: any E6LifecycleJournalStore
    private let publisher: BusinessDataRepositoryPublisherAdapter?
    public init(deployment: E6PackageDeploymentService, journal: any E6LifecycleJournalStore,
                publisher: BusinessDataRepositoryPublisherAdapter? = nil) {
        self.deployment = deployment; self.journal = journal; self.publisher = publisher
    }

    /// Re-publishes unfinished E6 journal state after restart. The journal remains authoritative;
    /// publication failure never triggers a filesystem replay or changes deployment state.
    public func republishUnfinishedProjections() async throws {
        for entry in try await journal.loadUnfinished() { try await publishProjection(entry) }
    }

    public func republishAllProjections() async throws {
        for entry in try await journal.loadAll() { try await publishProjection(entry) }
    }

    private func publishProjection(_ entry: E6LifecycleJournalEntry) async throws {
        guard let publisher else { return }
        let revision = UInt64(max(1, entry.updatedAt.timeIntervalSince1970 * 1_000))
        try await publisher.publish(kind: .deploymentState, entityID: entry.journalID,
            revision: revision, value: entry, sourceRecordIDs: [entry.packageIdentifier],
            correlationID: entry.journalID, updatedAt: entry.updatedAt)
        if let receipt = entry.deploymentReceipt {
            try await publisher.publish(kind: .installationReceipt, entityID: receipt.transactionID,
                revision: revision, value: receipt, sourceRecordIDs: [entry.journalID, entry.packageIdentifier],
                correlationID: entry.journalID, updatedAt: entry.updatedAt)
        }
    }
    public func update(packageIdentifier: String, plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        try await perform(packageIdentifier: packageIdentifier, operation: .update, plan: plan)
    }
    public func restore(packageIdentifier: String, plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        try await perform(packageIdentifier: packageIdentifier, operation: .restore, plan: plan)
    }
    /// Rolls back a just-applied update when E8 cannot atomically commit its new Receipt.
    /// This keeps rollback inside the E6 lifecycle boundary.
    public func rollback(_ receipt: E6DeploymentReceipt, packageIdentifier: String) async throws {
        guard receipt.transactionID.range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil,
              var entry = try await journal.load(journalID: receipt.transactionID),
              entry.packageIdentifier == packageIdentifier, entry.operation == .update,
              entry.deploymentReceipt == receipt else {
            throw SystemWriteAdapterError.invalidPlan("找不到与本次 Managed 更新完全匹配的 E6 Journal/Receipt，拒绝执行回滚。")
        }
        do {
            try deployment.rollback(receipt)
            entry.state = .rolledBack
            entry.diagnostic = "E8 Receipt 提交失败后，E6 已依据本次更新回执恢复旧部署。"
            entry.updatedAt = Date()
            try await journal.save(entry)
            try? await publishProjection(entry)
        } catch {
            entry.state = .rollbackRequired
            entry.diagnostic = "Managed 更新回滚失败，需要文件系统对账：\(error.localizedDescription)"
            entry.updatedAt = Date()
            try? await journal.save(entry)
            throw error
        }
    }

    /// Marks the E8 inventory/Receipt commit as durable after an E6 update deployment.
    /// Until this acknowledgement, the journal remains discoverable after process restart.
    public func markInventoryCommitted(transactionID: String, packageIdentifier: String) async throws {
        guard transactionID.range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil,
              var entry = try await journal.load(journalID: transactionID),
              entry.packageIdentifier == packageIdentifier,
              (entry.operation == .update || entry.operation == .uninstall),
              entry.state == .inventoryCommitPending,
              (entry.operation == .uninstall || entry.deploymentReceipt?.transactionID == transactionID) else {
            throw SystemWriteAdapterError.invalidPlan("E6 Journal 不处于可确认的 E8 提交等待状态。")
        }
        entry.state = .committed
        entry.diagnostic = entry.operation == .uninstall ? "E6/E8 Managed Manifest、Receipt 与库存删除已完成提交。" : "E8 Managed Manifest、Receipt 与库存已完成原子提交。"
        entry.updatedAt = Date()
        try await journal.save(entry)
        try await publishProjection(entry)
    }

    /// Marks an update as unresolved when E6/E8 repository compensation cannot be proven.
    /// This method only updates the durable Journal; it never rolls files forward or backward.
    public func markRepositoryReconciliationRequired(transactionID: String, packageIdentifier: String,
                                                     diagnostic: String) async throws {
        guard transactionID.range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil,
              var entry = try await journal.load(journalID: transactionID),
              entry.packageIdentifier == packageIdentifier, entry.operation == .update,
              entry.deploymentReceipt?.transactionID == transactionID,
              entry.state == .inventoryCommitPending || entry.state == .executing else {
            throw SystemWriteAdapterError.invalidPlan("E6 Journal 不满足 Repository 对账标记条件。")
        }
        entry.state = .reconciliationRequired
        entry.diagnostic = diagnostic
        entry.updatedAt = Date()
        try await journal.save(entry)
        try await publishProjection(entry)
    }

    /// Records an explicitly verified cross-store outcome. This changes Journal metadata only;
    /// it never invokes the filesystem writer or performs rollback/replay.
    public func recordVerifiedReconciliation(journalID: String, resolvedState: E6LifecycleJournalState,
                                             diagnostic: String) async throws {
        guard resolvedState == .committed || resolvedState == .rolledBack,
              var entry = try await journal.load(journalID: journalID),
              (entry.operation == .update || entry.operation == .install || entry.operation == .uninstall), entry.state == .reconciliationRequired,
              (entry.operation == .uninstall || entry.deploymentReceipt?.transactionID == entry.journalID) else {
            throw SystemWriteAdapterError.invalidPlan("E6 Journal 不满足已验证对账结果的记录条件。")
        }
        entry.state = resolvedState
        entry.diagnostic = diagnostic
        entry.updatedAt = Date()
        try await journal.save(entry)
        try await publishProjection(entry)
    }

    public func uninstall(packageIdentifier: String, installedReceipt: E6DeploymentReceipt, jobID: InstallJobID) async throws {
        guard installedReceipt.completedOperationCount == installedReceipt.artifacts.count,
              installedReceipt.completedOperationCount > 0,
              installedReceipt.artifacts.allSatisfy({ $0.installedSHA256.count == 64 && $0.installedSHA256.allSatisfy(\.isHexDigit) }),
              Set(installedReceipt.artifacts.map(\.destinationPath)).count == installedReceipt.artifacts.count else {
            throw SystemWriteAdapterError.invalidPlan("卸载 Receipt 不完整或包含重复目标路径。")
        }
        let checkpoints = installedReceipt.artifacts.enumerated().map { index, artifact in
            E6FileOperationCheckpoint(index: index,
                operation: E6FileOperation(absoluteVerifiedDestination: artifact.destinationPath,
                    artifactReference: "installed-receipt:\(installedReceipt.transactionID):\(index)",
                    expectedSHA256: artifact.installedSHA256, operationKind: .replaceExisting,
                    expectedCurrentSHA256: artifact.installedSHA256),
                state: .intentPersisted, backupPath: artifact.backupPath, previousSHA256: artifact.previousSHA256)
        }
        var entry = E6LifecycleJournalEntry(journalID: jobID.rawValue, packageIdentifier: packageIdentifier,
            operation: .uninstall, state: .prepared, deploymentReceipt: installedReceipt, fileCheckpoints: checkpoints)
        try await journal.save(entry); entry.state = .executing; entry.updatedAt = Date(); try await journal.save(entry)
        do {
            let initialEntry = entry
            try await deployment.rollback(installedReceipt) { progress in
                guard checkpoints.indices.contains(progress.index),
                      checkpoints[progress.index].destinationPath == progress.artifact.destinationPath,
                      installedReceipt.artifacts.indices.contains(progress.index),
                      installedReceipt.artifacts[progress.index] == progress.artifact else {
                    throw SystemWriteAdapterError.invalidPlan("卸载回滚进度与持久化 Receipt/检查点不匹配。")
                }
                var current = try await self.journal.load(journalID: initialEntry.journalID) ?? initialEntry
                var values = current.fileCheckpoints ?? checkpoints
                guard values.indices.contains(progress.index),
                      values[progress.index].destinationPath == progress.artifact.destinationPath else {
                    throw SystemWriteAdapterError.invalidPlan("卸载 Journal 检查点集合在执行期间发生变化。")
                }
                var checkpoint = values[progress.index]
                switch progress.state {
                case .started:
                    guard checkpoint.state == .intentPersisted || checkpoint.state == .needsReconciliation else {
                        throw SystemWriteAdapterError.invalidPlan("卸载文件回滚重复进入 started 状态。")
                    }
                    checkpoint.state = .executing
                case .completed:
                    guard checkpoint.state == .executing else {
                        throw SystemWriteAdapterError.invalidPlan("卸载文件回滚未先持久化 started 检查点。")
                    }
                    checkpoint.state = .completed
                    checkpoint.observedSHA256 = progress.artifact.previousSHA256?.lowercased()
                }
                values[progress.index] = checkpoint
                current.fileCheckpoints = values
                current.updatedAt = Date()
                try await self.journal.save(current)
            }
            // Progress callbacks persist per-file checkpoints. Reload the latest durable entry
            // before changing the transaction state; saving the original local value here would
            // overwrite every completed checkpoint with its initial intentPersisted state.
            var latest = try await journal.load(journalID: entry.journalID) ?? entry
            guard let persisted = latest.fileCheckpoints,
                  persisted.count == installedReceipt.artifacts.count,
                  persisted.allSatisfy({ $0.state == .completed }) else {
                throw SystemWriteAdapterError.unavailable("E6 卸载回滚返回成功，但持久化逐文件检查点并未全部完成。")
            }
            latest.state = .inventoryCommitPending
            latest.diagnostic = "E6 文件恢复已完成，等待 E6/E8 Managed 身份与库存删除提交确认。"
            latest.updatedAt = Date(); try await journal.save(latest)
            entry = latest
            try? await publishProjection(latest)
        } catch {
            var latest = (try? await journal.load(journalID: entry.journalID)) ?? entry
            latest.state = .rollbackRequired
            latest.diagnostic = error.localizedDescription
            latest.fileCheckpoints = (latest.fileCheckpoints ?? checkpoints).map { checkpoint in
                var pending = checkpoint
                if pending.state != .completed { pending.state = .needsReconciliation }
                return pending
            }
            latest.updatedAt = Date(); try await journal.save(latest)
            throw error
        }
    }
    /// Explicitly resumes an interrupted uninstall rollback. Adapter rollback operations are
    /// idempotent only for the exact recorded pre-install state; unknown bytes still fail closed.
    public func resumeUninstallRollback(journalID: String, packageIdentifier: String) async throws {
        guard let loadedEntry = try await journal.load(journalID: journalID),
              loadedEntry.packageIdentifier == packageIdentifier, loadedEntry.operation == .uninstall,
              loadedEntry.state == .rollbackRequired || loadedEntry.state == .reconciliationRequired,
              let receipt = loadedEntry.deploymentReceipt,
              receipt.completedOperationCount == receipt.artifacts.count,
              let checkpoints = loadedEntry.fileCheckpoints,
              checkpoints.count == receipt.artifacts.count,
              Set(checkpoints.map(\.destinationPath)).count == checkpoints.count,
              Set(checkpoints.map(\.destinationPath)) == Set(receipt.artifacts.map(\.destinationPath)),
              checkpoints.enumerated().allSatisfy({ offset, checkpoint in
                  checkpoint.index == offset && receipt.artifacts.indices.contains(checkpoint.index) &&
                  receipt.artifacts[checkpoint.index].destinationPath == checkpoint.destinationPath
              }) else {
            throw SystemWriteAdapterError.invalidPlan("找不到完整且可恢复的 Managed 卸载 Journal/Receipt/检查点。")
        }
        var entry = loadedEntry
        let resumeEntry = loadedEntry
        entry.state = .executing
        entry.diagnostic = "用户确认后继续执行幂等卸载回滚；每个目标仅接受安装后摘要或精确安装前状态。"
        entry.updatedAt = Date()
        try await journal.save(entry)
        do {
            try await deployment.rollback(receipt) { progress in
                guard receipt.artifacts.indices.contains(progress.index),
                      receipt.artifacts[progress.index] == progress.artifact,
                      checkpoints.indices.contains(progress.index),
                      checkpoints[progress.index].destinationPath == progress.artifact.destinationPath else {
                    throw SystemWriteAdapterError.invalidPlan("续做回滚进度与持久化 Receipt 不匹配。")
                }
                var latest = try await self.journal.load(journalID: journalID) ?? resumeEntry
                var values = latest.fileCheckpoints ?? checkpoints
                var checkpoint = values[progress.index]
                switch progress.state {
                case .started:
                    guard checkpoint.state == .intentPersisted || checkpoint.state == .needsReconciliation ||
                          checkpoint.state == .completed else {
                        throw SystemWriteAdapterError.invalidPlan("续做回滚检查点状态非法。")
                    }
                    checkpoint.state = .executing
                case .completed:
                    guard checkpoint.state == .executing || checkpoint.state == .completed else {
                        throw SystemWriteAdapterError.invalidPlan("续做回滚缺少 started 检查点。")
                    }
                    checkpoint.state = .completed
                    checkpoint.observedSHA256 = progress.artifact.previousSHA256?.lowercased()
                }
                values[progress.index] = checkpoint
                latest.fileCheckpoints = values
                latest.updatedAt = Date()
                try await self.journal.save(latest)
            }
            guard let latest = try await journal.load(journalID: journalID),
                  let persisted = latest.fileCheckpoints,
                  persisted.count == receipt.artifacts.count,
                  persisted.allSatisfy({ $0.state == .completed }) else {
                throw SystemWriteAdapterError.unavailable("续做回滚返回成功，但逐文件检查点未全部完成。")
            }
            var committed = latest
            committed.state = .inventoryCommitPending
            committed.diagnostic = "卸载文件回滚已全部完成，等待 E6/E8 Managed 身份与库存删除提交。"
            committed.updatedAt = Date()
            try await journal.save(committed)
            try? await publishProjection(committed)
        } catch {
            var latest = (try? await journal.load(journalID: journalID)) ?? resumeEntry
            latest.state = .rollbackRequired
            latest.diagnostic = "卸载回滚续做中断，保留逐文件进度：\(error.localizedDescription)"
            latest.fileCheckpoints = (latest.fileCheckpoints ?? checkpoints).map { value in
                var value = value
                if value.state != .completed { value.state = .needsReconciliation }
                return value
            }
            latest.updatedAt = Date()
            try await journal.save(latest)
            throw error
        }
    }

    public func unfinishedTransactions() async throws -> [E6LifecycleJournalEntry] { try await journal.loadUnfinished() }

    /// Binds post-crash Persona99 file evidence to the exact persisted deployment plan before
    /// producing a recovery assessment. This method records evidence only; it never mutates files.
    public func assessInterruptedFileTransaction(journalID: String,
        evidence: [Persona99FileRecoveryEvidence]) async throws -> Persona99TransactionRecoveryAssessment {
        guard var entry = try await journal.load(journalID: journalID),
              [.prepared, .executing, .rollbackRequired, .reconciliationRequired, .inventoryCommitPending].contains(entry.state),
              let checkpoints = entry.fileCheckpoints, let plan = entry.deploymentPlan,
              checkpoints.count == plan.operations.count, evidence.count == checkpoints.count else {
            throw SystemWriteAdapterError.invalidPlan("找不到完整的中断事务计划/检查点，不能进行自动恢复评估。")
        }
        let checkpointByIndex = Dictionary(uniqueKeysWithValues: checkpoints.map { ($0.index, $0) })
        let planByIndex = Dictionary(uniqueKeysWithValues: plan.operations.enumerated().map { ($0.offset, $0.element) })
        guard Set(evidence.map(\.index)).count == evidence.count else {
            throw SystemWriteAdapterError.invalidPlan("恢复证据包含重复文件索引。")
        }
        for item in evidence {
            guard let checkpoint = checkpointByIndex[item.index], let operation = planByIndex[item.index],
                  checkpoint.destinationPath == item.destinationPath,
                  operation.destinationPath == item.destinationPath,
                  operation.expectedSHA256.lowercased() == item.expectedNewSHA256,
                  operation.expectedCurrentSHA256?.lowercased() == item.expectedPreviousSHA256,
                  checkpoint.backupPath == item.observedBackupPath else {
                throw SystemWriteAdapterError.invalidPlan("恢复证据与持久化部署计划不一致（index=\(item.index)）。")
            }
        }
        let assessment = Persona99TransactionRecoveryPlanner.assess(state: entry.state, evidence: evidence)
        entry.state = .reconciliationRequired
        entry.diagnostic = "Persona99 中断事务证据评估：\(assessment.outcome.rawValue)。\(assessment.summary) 未执行文件写入。"
        entry.updatedAt = Date()
        try await journal.save(entry)
        return assessment
    }

    /// Reconciles journal entries after process restart. It never replays an install/update plan
    /// whose exact operation plan was not durably journaled. Entries without a receipt are moved
    /// to reconciliationRequired for an explicit inventory/filesystem audit.
    public func reconcileUnfinishedTransactions() async throws -> [E6LifecycleJournalEntry] {
        let pending = try await journal.loadUnfinished()
        var results: [E6LifecycleJournalEntry] = []
        for original in pending {
            var entry = original
            guard entry.state == .rollbackRequired || entry.state == .executing || entry.state == .prepared || entry.state == .inventoryCommitPending else {
                results.append(entry); continue
            }
            if entry.state == .inventoryCommitPending {
                entry.state = .reconciliationRequired
                entry.diagnostic = "E6 部署已完成，但尚无持久化的 E8 提交确认。必须比较当前 E8 Receipt、Manifest 与实际文件摘要；禁止自动回滚或重放。"
                entry.updatedAt = Date()
                try await journal.save(entry)
                results.append(entry)
                continue
            }
            // Startup recovery is evidence-only. Even a persisted receipt is not permission to
            // mutate the filesystem after an arbitrary process interruption; a user-approved,
            // freshly verified reconciliation decision must select the next action.
            entry.fileCheckpoints = (entry.fileCheckpoints ?? []).map { checkpoint in
                var pending = checkpoint; pending.state = .needsReconciliation; return pending
            }
            entry.state = .reconciliationRequired
            entry.diagnostic = "检测到中断的 E6 生命周期事务（\(original.state.rawValue)）。启动恢复仅保留证据并进入受控对账；为避免盲目重放，不自动回滚或覆盖文件。"
            entry.updatedAt = Date()
            try await journal.save(entry)
            results.append(entry)
        }
        return results
    }
    private func perform(packageIdentifier: String, operation: E6LifecycleOperation, plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        guard plan.packageIdentity == packageIdentifier, !plan.operations.isEmpty else {
            throw SystemWriteAdapterError.invalidPlan("Lifecycle package identity 与 DeploymentPlan 不一致。")
        }
        let checkpoints = plan.operations.enumerated().map { E6FileOperationCheckpoint(index: $0.offset, operation: $0.element) }
        let journalID = operation == .update ? plan.jobID.rawValue : UUID().uuidString
        guard journalID.range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil else {
            throw SystemWriteAdapterError.invalidPlan("InstallJob ID 不符合 E6 Journal 标识格式。")
        }
        var entry = E6LifecycleJournalEntry(journalID: journalID, packageIdentifier: packageIdentifier, operation: operation,
                                            deploymentPlan: plan, fileCheckpoints: checkpoints)
        try await journal.save(entry); entry.state = .executing; entry.updatedAt = Date(); try await journal.save(entry)
        do {
            let journalID = entry.journalID
            let initialEntry = entry
            let receipt = try await deployment.deploy(plan) { progress in
                guard checkpoints.indices.contains(progress.index) else {
                    throw SystemWriteAdapterError.unavailable("E6 文件进度索引越界。")
                }
                var current = try await self.journal.load(journalID: journalID) ?? initialEntry
                var fileCheckpoints = current.fileCheckpoints ?? checkpoints
                var checkpoint = fileCheckpoints[progress.index]
                switch progress.state {
                case .started:
                    checkpoint.state = .executing
                    checkpoint.backupPath = progress.backupPath
                    checkpoint.previousSHA256 = progress.previousSHA256
                case .completed:
                    guard progress.observedSHA256?.lowercased() == progress.expectedSHA256.lowercased() else {
                        throw SystemWriteAdapterError.unavailable("E6 文件完成事件缺少匹配的写后摘要。")
                    }
                    checkpoint.state = .completed
                    checkpoint.observedSHA256 = progress.observedSHA256
                    checkpoint.backupPath = progress.backupPath
                    checkpoint.previousSHA256 = progress.previousSHA256
                }
                fileCheckpoints[progress.index] = checkpoint
                current.fileCheckpoints = fileCheckpoints
                current.updatedAt = Date()
                try await self.journal.save(current)
            }
            let receiptMatchesPlan = plan.operations.allSatisfy { operation in
                receipt.artifacts.filter { $0.destinationPath == operation.destinationPath }.count == 1 &&
                receipt.artifacts.first(where: { $0.destinationPath == operation.destinationPath })?.installedSHA256.lowercased() == operation.expectedSHA256.lowercased()
            }
            guard receipt.transactionID == plan.jobID.rawValue,
                  receipt.completedOperationCount == plan.operations.count,
                  receipt.artifacts.count == plan.operations.count, receiptMatchesPlan else {
                throw SystemWriteAdapterError.unavailable("E6 Lifecycle 部署回执与逐文件计划不一致。")
            }
            entry.deploymentReceipt = receipt
            let latestJournal = try await journal.load(journalID: entry.journalID) ?? entry
            entry.fileCheckpoints = (latestJournal.fileCheckpoints ?? checkpoints).map { checkpoint in
                var completed = checkpoint; completed.state = .completed
                completed.observedSHA256 = receipt.artifacts.first(where: { $0.destinationPath == checkpoint.destinationPath })?.installedSHA256
                if let artifact = receipt.artifacts.first(where: { $0.destinationPath == checkpoint.destinationPath }) {
                    completed.backupPath = artifact.backupPath; completed.previousSHA256 = artifact.previousSHA256
                }
                return completed
            }
            entry.state = operation == .update ? .inventoryCommitPending : .committed
            entry.diagnostic = operation == .update ? "E6 更新部署已完成，等待 E8 原子提交确认。" : nil
            entry.updatedAt = Date(); try await journal.save(entry)
            try? await publishProjection(entry)
            return receipt
        } catch {
            entry.state = .rollbackRequired; entry.diagnostic = error.localizedDescription
            entry.fileCheckpoints = (entry.fileCheckpoints ?? []).map { checkpoint in
                var pending = checkpoint; pending.state = .needsReconciliation; return pending
            }
            entry.updatedAt = Date(); try await journal.save(entry)
            throw error
        }
    }
}
