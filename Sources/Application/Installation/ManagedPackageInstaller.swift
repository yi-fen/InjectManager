import Foundation

public enum E6ManagedPackageInstallStage: Sendable { case executionStarted, verificationStarted, inventoryCommitStarted, completed }

public enum E6ManagedPackageInstallError: Error, LocalizedError, Equatable {
    case invalidManifest
    case environmentBlocked([String])
    case planMismatch
    case incompleteDeployment
    case receiptMismatch
    case inventoryCommitFailed(String, rollback: String?)
    public var errorDescription: String? {
        switch self {
        case .invalidManifest: return "Managed Package Manifest 不完整或身份无效。"
        case .environmentBlocked(let reasons): return "E7 阻止 Managed Package 安装：" + reasons.joined(separator: "；")
        case .planMismatch: return "E6 部署计划与 Managed Package Manifest 不一致。"
        case .incompleteDeployment: return "E6 未完成全部文件操作，不能生成安装回执。"
        case .receiptMismatch: return "E6 部署回执未覆盖 Manifest 中的全部组件摘要。"
        case .inventoryCommitFailed(let reason, let rollback): return "文件部署已完成，但 E8 登记失败：\(reason)。回滚：\(rollback ?? "未能执行，需对账")"
        }
    }
}

/// Package-level Managed installer orchestration. E6 performs the writes; E8 is called only after
/// an independently verified deployment receipt exists. This service does not analyze E3-E5.
public struct E6ManagedPackageInstaller: Sendable {
    private let deployment: E6PackageDeploymentService
    private let registrar: any E6ManagedPackageRegistrationPort
    private let environmentAdmission: any ManagedPackageEnvironmentAdmissionProviding
    private let environmentSnapshotProvider: (any DeviceEnvironmentSnapshotProviding)?
    private let dpkgPathOwnershipInspector: (any DPKGPathOwnershipInspecting)?
    private let journal: (any E6LifecycleJournalStore)?
    private let publisher: BusinessDataRepositoryPublisherAdapter?

    public init(deployment: E6PackageDeploymentService, registrar: any E6ManagedPackageRegistrationPort,
                environmentAdmission: any ManagedPackageEnvironmentAdmissionProviding,
                environmentSnapshotProvider: (any DeviceEnvironmentSnapshotProviding)? = nil,
                dpkgPathOwnershipInspector: (any DPKGPathOwnershipInspecting)? = nil,
                journal: (any E6LifecycleJournalStore)? = nil,
                publisher: BusinessDataRepositoryPublisherAdapter? = nil) {
        self.deployment = deployment; self.registrar = registrar; self.environmentAdmission = environmentAdmission
        self.environmentSnapshotProvider = environmentSnapshotProvider; self.dpkgPathOwnershipInspector = dpkgPathOwnershipInspector
        self.journal = journal
        self.publisher = publisher
    }

    private func publishCommittedState(_ entry: E6LifecycleJournalEntry, receipt: ManagedInstallReceipt? = nil) async throws {
        guard let publisher else { return }
        let revision = UInt64(max(1, entry.updatedAt.timeIntervalSince1970 * 1_000))
        try await publisher.publish(kind: .deploymentState, entityID: entry.journalID,
            revision: revision, value: entry, sourceRecordIDs: [entry.packageIdentifier],
            correlationID: entry.journalID, updatedAt: entry.updatedAt)
        if let deploymentReceipt = receipt?.deploymentReceipt {
            try await publisher.publish(kind: .installationReceipt, entityID: deploymentReceipt.transactionID,
                revision: revision, value: deploymentReceipt,
                sourceRecordIDs: [entry.journalID, entry.packageIdentifier],
                correlationID: entry.journalID, updatedAt: entry.updatedAt)
        }
    }

    public func republishUnfinishedProjections() async throws {
        guard let journal else { return }
        for entry in try await journal.loadUnfinished() { try await publishCommittedState(entry) }
    }

    public func republishAllProjections() async throws {
        guard let journal, let publisher else { return }
        for entry in try await journal.loadAll() {
            let revision = UInt64(max(1, entry.updatedAt.timeIntervalSince1970 * 1_000))
            try await publisher.publish(kind: .deploymentState, entityID: entry.journalID,
                revision: revision, value: entry, sourceRecordIDs: [entry.packageIdentifier],
                correlationID: entry.journalID, updatedAt: entry.updatedAt)
            if let deploymentReceipt = entry.deploymentReceipt {
                try await publisher.publish(kind: .installationReceipt, entityID: deploymentReceipt.transactionID,
                    revision: revision, value: deploymentReceipt, sourceRecordIDs: [entry.journalID, entry.packageIdentifier],
                    correlationID: entry.journalID, updatedAt: entry.updatedAt)
            }
        }
    }

    private func isPostCommitRecoveryRequired(_ error: E6E8ManagedPackageConsistencyError) -> Bool {
        switch error {
        case .rollbackFailed, .sharedProjectionPublicationFailed: return true
        case .projectionCommitFailed, .authoritativeCommitFailed, .authoritativeIdentityConflict: return false
        }
    }

    public func install(manifest: ManagedPackageManifest, record: ManagedPackageRecord,
                        plan: E6DeploymentPlan,
                        onStage: @escaping @Sendable (E6ManagedPackageInstallStage) async -> Void = { _ in }) async throws -> ManagedInstallReceipt {
        switch await environmentAdmission.managedPackageInstallationAdmission() {
        case .allowed: break
        case .blocked(let reasons): throw E6ManagedPackageInstallError.environmentBlocked(reasons)
        }
        guard manifest.managedPackageIdentifier.hasPrefix("im.managed."),
              !manifest.pluginIdentifiers.isEmpty, !manifest.components.isEmpty,
              Set(manifest.components.map(\.destinationPath)).count == manifest.components.count,
              manifest.components.allSatisfy({ manifest.pluginIdentifiers.contains($0.pluginIdentifier) }),
              record.managedPackageIdentifier == manifest.managedPackageIdentifier,
              record.manifestIdentifier == manifest.manifestIdentifier,
              record.pluginIdentifiers == manifest.pluginIdentifiers,
              record.pluginIdentityDescriptors == manifest.pluginIdentityDescriptors,
              record.state == .installed else { throw E6ManagedPackageInstallError.invalidManifest }
        guard !manifest.pluginIdentifiers.isEmpty, !manifest.pluginIdentityDescriptors.isEmpty,
              Set(manifest.pluginIdentityDescriptors.map(\.pluginIdentifier)) == Set(manifest.pluginIdentifiers) else {
            throw E6ManagedPackageInstallError.invalidManifest
        }
        let repositoryDescriptors = manifest.pluginIdentityDescriptors.filter { $0.source.kind == .repositoryDownload }
        if !repositoryDescriptors.isEmpty {
            let originalSHA = manifest.originalInputSHA256?.lowercased()
            guard (manifest.inputFormat == .convertedPluginDEBFallback || manifest.inputFormat == .incompletePluginDEB),
                  let originalSHA, originalSHA.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
                  record.originalInputSHA256?.caseInsensitiveCompare(originalSHA) == .orderedSame,
                  record.version == repositoryDescriptors.first?.source.debianVersion,
                  record.architecture == repositoryDescriptors.first?.source.debianArchitecture,
                  repositoryDescriptors.allSatisfy({ descriptor in
                      let source = descriptor.source
                      let download = source.downloadURL.flatMap(URL.init(string:))
                      let indexVersion = descriptor.versionEvidence.first {
                          $0.kind == .debianPackageVersion && $0.origin == .repositoryPackagesIndex
                      }?.value
                      return source.repositoryTrust == .authenticated &&
                          source.originalInputSHA256?.caseInsensitiveCompare(originalSHA) == .orderedSame &&
                          source.debianPackageIdentifier?.isEmpty == false &&
                          descriptor.debianPackageIdentifier?.caseInsensitiveCompare(source.debianPackageIdentifier ?? "") == .orderedSame &&
                          source.debianVersion?.isEmpty == false && indexVersion == source.debianVersion &&
                          source.debianArchitecture?.isEmpty == false &&
                          source.repositoryIdentifier?.isEmpty == false && source.packageFilename?.isEmpty == false &&
                          download?.host != nil && ["http", "https"].contains(download?.scheme?.lowercased() ?? "") &&
                          !descriptor.dylibs.isEmpty && descriptor.dylibs.allSatisfy({
                              $0.architecture != "unknown" && $0.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil
                          }) && !descriptor.plists.isEmpty && descriptor.plists.allSatisfy({
                              $0.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil && !$0.targetBundleIdentifiers.isEmpty
                          })
                  }) else { throw E6ManagedPackageInstallError.invalidManifest }
        }
        guard plan.packageIdentity == manifest.managedPackageIdentifier,
              plan.operations.count == manifest.components.count,
              plan.pluginIdentityDescriptors == manifest.pluginIdentityDescriptors else { throw E6ManagedPackageInstallError.planMismatch }
        let operationsByDestination = Dictionary(uniqueKeysWithValues: plan.operations.map { ($0.destinationPath, $0) })
        for component in manifest.components {
            guard let operation = operationsByDestination[component.destinationPath],
                  operation.expectedSHA256.lowercased() == component.sha256.lowercased(),
                  operation.operationKind == .install || operation.expectedCurrentSHA256 != nil else {
                throw E6ManagedPackageInstallError.planMismatch
            }
        }

        let repositoryBacked = manifest.pluginIdentityDescriptors.contains { $0.source.kind == .repositoryDownload }
        if repositoryBacked {
            let originalSHA = manifest.originalInputSHA256?.lowercased()
            guard (manifest.inputFormat == .convertedPluginDEBFallback || manifest.inputFormat == .incompletePluginDEB),
                  let originalSHA, originalSHA.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
                  record.originalInputSHA256?.caseInsensitiveCompare(originalSHA) == .orderedSame,
                  record.version == repositoryDescriptors.first?.source.debianVersion,
                  record.architecture == repositoryDescriptors.first?.source.debianArchitecture,
                  repositoryDescriptors.allSatisfy({ descriptor in
                      let source = descriptor.source
                      let download = source.downloadURL.flatMap(URL.init(string:))
                      let indexVersion = descriptor.versionEvidence.first {
                          $0.kind == .debianPackageVersion && $0.origin == .repositoryPackagesIndex
                      }?.value
                      return source.repositoryTrust == .authenticated &&
                          source.originalInputSHA256?.caseInsensitiveCompare(originalSHA) == .orderedSame &&
                          source.debianPackageIdentifier?.isEmpty == false &&
                          descriptor.debianPackageIdentifier?.caseInsensitiveCompare(source.debianPackageIdentifier ?? "") == .orderedSame &&
                          source.debianVersion?.isEmpty == false && indexVersion == source.debianVersion &&
                          source.debianArchitecture?.isEmpty == false &&
                          source.repositoryIdentifier?.isEmpty == false && source.packageFilename?.isEmpty == false &&
                          download?.host != nil && ["http", "https"].contains(download?.scheme?.lowercased() ?? "") &&
                          !descriptor.dylibs.isEmpty && descriptor.dylibs.allSatisfy({
                              $0.architecture != "unknown" && $0.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil
                          }) && !descriptor.plists.isEmpty && descriptor.plists.allSatisfy({
                              $0.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil && !$0.targetBundleIdentifiers.isEmpty
                          })
                  }) else { throw E6ManagedPackageInstallError.invalidManifest }
        }

        guard let environmentSnapshotProvider, let dpkgPathOwnershipInspector else {
            throw E6ManagedPackageInstallError.environmentBlocked(["Managed Green Path 缺少 E7 环境快照或 DPKG 文件所有权检查器；拒绝执行任何文件写入。"])
        }
        do {
            let environment = await environmentSnapshotProvider.deviceEnvironmentSnapshot()
            if repositoryBacked {
                let allDylibIdentities = manifest.pluginIdentityDescriptors.flatMap(\.dylibs)
                let availableArchitectures = Set(allDylibIdentities.map { $0.architecture.lowercased() })
                let requiredArchitecture = environment.architecture.lowercased()
                let dylibsByComponent = Dictionary(grouping: allDylibIdentities, by: \.componentRelativePath)
                let architectureCompatible = !dylibsByComponent.isEmpty && dylibsByComponent.values.allSatisfy { slices in
                    slices.contains { available in
                        let architecture = available.architecture.lowercased()
                        return architecture == requiredArchitecture || (requiredArchitecture == "arm64e" && architecture == "arm64")
                    }
                }
                guard !requiredArchitecture.isEmpty, requiredArchitecture != "unknown", architectureCompatible else {
                    throw E6ManagedPackageInstallError.environmentBlocked(["Managed Dylib Mach-O 架构与当前 E7 设备架构不匹配或无法确认。设备：\(environment.architecture)；Dylib：\(availableArchitectures.sorted().joined(separator: ", "))"])
                }
            }
            let ownership = await dpkgPathOwnershipInspector.inspect(
                paths: manifest.components.map(\.destinationPath), environment: environment)
            guard ownership.isClear else {
                throw E6ManagedPackageInstallError.environmentBlocked(["E6 写入前 DPKG 文件所有权复核未通过：\(ownership.state.rawValue)"] + ownership.diagnostics)
            }
        }
        let initialCheckpoints = plan.operations.enumerated().map { E6FileOperationCheckpoint(index: $0.offset, operation: $0.element) }
        var journalEntry = E6LifecycleJournalEntry(journalID: plan.jobID.rawValue, packageIdentifier: manifest.managedPackageIdentifier, operation: .install,
                                                   deploymentPlan: plan, fileCheckpoints: initialCheckpoints,
                                                   managedPackageRecord: record, managedPackageManifest: manifest)
        try await journal?.save(journalEntry)
        journalEntry.state = .executing; journalEntry.updatedAt = Date(); try await journal?.save(journalEntry)
        await onStage(.executionStarted)
        let deploymentReceipt: E6DeploymentReceipt
        do {
            let journalID = journalEntry.journalID
            let initialEntry = journalEntry
            let receipt = try await deployment.deploy(plan) { progress in
                guard initialCheckpoints.indices.contains(progress.index) else {
                    throw SystemWriteAdapterError.unavailable("E6 文件进度索引越界。")
                }
                guard let journal else { return }
                var current = try await journal.load(journalID: journalID) ?? initialEntry
                var checkpoints = current.fileCheckpoints ?? initialCheckpoints
                var checkpoint = checkpoints[progress.index]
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
                checkpoints[progress.index] = checkpoint
                current.fileCheckpoints = checkpoints
                current.updatedAt = Date()
                try await journal.save(current)
            }
            deploymentReceipt = receipt
        }
        catch {
            if let journal, let latest = try? await journal.load(journalID: journalEntry.journalID) {
                journalEntry.fileCheckpoints = latest.fileCheckpoints ?? journalEntry.fileCheckpoints
            }
            journalEntry.state = .reconciliationRequired
            journalEntry.fileCheckpoints = (journalEntry.fileCheckpoints ?? initialCheckpoints).map { checkpoint in
                var pending = checkpoint
                if pending.state != .completed { pending.state = .needsReconciliation }
                return pending
            }
            journalEntry.diagnostic = "E6 执行未完成；不得盲目重放，需核对目标文件及备份：\(error.localizedDescription)"
            journalEntry.updatedAt = Date()
            try? await journal?.save(journalEntry)
            throw error
        }
        await onStage(.verificationStarted)
        var verified: [String: String] = [:]
        do {
            guard deploymentReceipt.completedOperationCount == plan.operations.count else {
                throw E6ManagedPackageInstallError.incompleteDeployment
            }
            for artifact in deploymentReceipt.artifacts { verified[artifact.destinationPath] = artifact.installedSHA256.lowercased() }
            for component in manifest.components {
                guard verified[component.destinationPath] == component.sha256.lowercased() else {
                    throw E6ManagedPackageInstallError.receiptMismatch
                }
            }
        } catch {
            journalEntry.deploymentReceipt = deploymentReceipt
            if let journal, let latest = try? await journal.load(journalID: journalEntry.journalID) {
                journalEntry.fileCheckpoints = latest.fileCheckpoints ?? journalEntry.fileCheckpoints
            }
            journalEntry.state = .reconciliationRequired
            journalEntry.diagnostic = "部署回执与 Manifest 不一致；文件系统已发生写入，禁止自动登记或盲目回滚：\(error.localizedDescription)"
            journalEntry.updatedAt = Date()
            try? await journal?.save(journalEntry)
            throw error
        }
        journalEntry.deploymentReceipt = deploymentReceipt
        if let journal, let latest = try await journal.load(journalID: journalEntry.journalID) {
            journalEntry.fileCheckpoints = latest.fileCheckpoints
        }
        journalEntry.fileCheckpoints = (journalEntry.fileCheckpoints ?? initialCheckpoints).map { checkpoint in
            var completed = checkpoint
            completed.state = .completed
            if let artifact = deploymentReceipt.artifacts.first(where: { $0.destinationPath == checkpoint.destinationPath }) {
                completed.observedSHA256 = artifact.installedSHA256
                completed.backupPath = artifact.backupPath
                completed.previousSHA256 = artifact.previousSHA256
            }
            return completed
        }
        let receipt = ManagedInstallReceipt(receiptIdentifier: record.receiptIdentifier, manifestIdentifier: manifest.manifestIdentifier,
            transactionIdentifier: deploymentReceipt.transactionID, verifiedArtifactSHA256: verified,
            isDeploymentVerified: true, deploymentReceipt: deploymentReceipt,
            identitySnapshotSHA256: ManagedPluginIdentityDigest.sha256(manifest.pluginIdentityDescriptors))
        // Persist the complete deployment receipt and the cross-store commit intent before
        // touching E6/E8. A crash during registration can then be reconciled by InstallJob ID.
        journalEntry.state = .inventoryCommitPending
        journalEntry.deploymentReceipt = deploymentReceipt
        journalEntry.managedInstallReceipt = receipt
        journalEntry.diagnostic = "E6 文件已验证；完整 Managed 身份登记意图与 Receipt 已持久化，等待 E6/E8 提交。"
        journalEntry.updatedAt = Date()
        try await journal?.save(journalEntry)
        await onStage(.inventoryCommitStarted)
        do {
            try await registrar.registerInstalledManagedPackage(record, manifest: manifest, receipt: receipt)
            journalEntry.state = .committed; journalEntry.updatedAt = Date(); try await journal?.save(journalEntry)
            try? await publishCommittedState(journalEntry, receipt: receipt)
            await onStage(.completed)
            return receipt
        } catch {
            var rollbackMessage: String?
            if let consistency = error as? E6E8ManagedPackageConsistencyError,
               isPostCommitRecoveryRequired(consistency) {
                // E6/E8 or the shared projection has already crossed its commit boundary.
                // Preserve verified files and receipts; never roll back files against committed ownership.
                rollbackMessage = "E6/E8 已提交但共享投影/跨库状态需要恢复；保留已验证部署，禁止自动文件回滚"
                journalEntry.state = .reconciliationRequired
            } else {
                do { try deployment.rollback(deploymentReceipt); rollbackMessage = "E6 事务回滚成功" }
                catch { rollbackMessage = "回滚不可用或失败：\(error.localizedDescription)" }
                journalEntry.state = rollbackMessage == "E6 事务回滚成功" ? .rolledBack : .rollbackRequired
            }
            journalEntry.diagnostic = error.localizedDescription; journalEntry.updatedAt = Date(); try? await journal?.save(journalEntry)
            throw E6ManagedPackageInstallError.inventoryCommitFailed(error.localizedDescription, rollback: rollbackMessage)
        }
    }
}
