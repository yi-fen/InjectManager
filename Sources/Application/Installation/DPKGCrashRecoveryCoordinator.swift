import Foundation

/// Reconciles durable DPKG intents against dpkg-query. It never replays a dpkg command.
public struct DPKGCrashRecoveryCoordinator: Sendable {
    private let jobs: InstallJobOrchestrator
    private let manager: any E6DPKGPackageManagerPort
    private let inventory: InventoryManagementService

    public init(jobs: InstallJobOrchestrator, manager: any E6DPKGPackageManagerPort,
                inventory: InventoryManagementService) {
        self.jobs = jobs; self.manager = manager; self.inventory = inventory
    }

    @discardableResult
    public func recoverAtStartup() async throws -> [DPKGRecoveryReport] {
        var reports: [DPKGRecoveryReport] = []
        for var intent in try await jobs.recoverableDPKGIntents() {
            guard let job = try await jobs.find(intent.jobID) else {
                intent.phase = .needsReconciliation; intent.lastDiagnostic = "InstallJob 缺失；保留 DPKG intent，不执行任何写入。"
                intent.updatedAt = .now; try await jobs.updateDPKGIntent(intent)
                reports.append(.init(jobID: intent.jobID, outcome: .indeterminate, diagnostic: intent.lastDiagnostic!)); continue
            }
            if job.state == .completed { intent.phase = .committed; intent.updatedAt = .now; try await jobs.updateDPKGIntent(intent); reports.append(.init(jobID: intent.jobID, outcome: .alreadyCommitted, diagnostic: "InstallJob 已完成，补齐 intent 终态。")); continue }
            // A prepared intent is durably written before the job enters executing and before dpkg is invoked.
            // Therefore a crash in this phase proves the command was not dispatched.
            if intent.phase == .prepared {
                try await confirmRolledBack(jobID: intent.jobID)
                intent.phase = .rolledBack; intent.updatedAt = .now; intent.lastDiagnostic = "DPKG 命令尚未派发；prepared intent 可安全结束为未执行。"
                try await jobs.updateDPKGIntent(intent)
                reports.append(.init(jobID: intent.jobID, outcome: .rolledBack, diagnostic: intent.lastDiagnostic!)); continue
            }
            let observed: E6DPKGInstallResult
            do { observed = try await manager.query(packageIdentifier: intent.packageIdentifier) }
            catch {
                intent.phase = .needsReconciliation; intent.updatedAt = .now; intent.lastDiagnostic = "dpkg-query 异常：\(error)"
                try await jobs.updateDPKGIntent(intent)
                try await requireReconciliation(jobID: intent.jobID, code: "DPKG_QUERY_FAILED")
                reports.append(.init(jobID: intent.jobID, outcome: .indeterminate, diagnostic: intent.lastDiagnostic!)); continue
            }
            guard observed.packageIdentifier.caseInsensitiveCompare(intent.packageIdentifier) == .orderedSame else {
                intent.phase = .needsReconciliation; intent.updatedAt = .now; intent.lastDiagnostic = "dpkg-query 返回的 Package ID 不匹配。"
                try await jobs.updateDPKGIntent(intent); try await requireReconciliation(jobID: intent.jobID, code: "DPKG_IDENTITY_MISMATCH")
                reports.append(.init(jobID: intent.jobID, outcome: .indeterminate, diagnostic: intent.lastDiagnostic!)); continue
            }
            switch DPKGRecoveryClassifier.classify(intent: intent, observed: observed) {
            case .committed:
                intent.phase = .inventoryCommitting; intent.updatedAt = .now; intent.lastDiagnostic = observed.diagnostic
                try await jobs.updateDPKGIntent(intent)
                try await requireReconciliation(jobID: intent.jobID, code: "DPKG_RECOVERY_COMMIT_VERIFICATION")
                let scan = try await inventory.scanInventory()
                guard scan.isAuthoritative && scan.isComplete else {
                    intent.phase = .needsReconciliation; intent.updatedAt = .now; intent.lastDiagnostic = "DPKG 状态吻合，但 E8 authoritative + complete 库存扫描未通过。"
                    try await jobs.updateDPKGIntent(intent)
                    reports.append(.init(jobID: intent.jobID, outcome: .indeterminate, diagnostic: intent.lastDiagnostic!)); continue
                }
                let inventoryPackages = try await inventory.dpkgPackages()
                let handoff = DPKGInventoryHandoffVerifier.verify(intent: intent, packages: inventoryPackages)
                guard handoff.isConsistent else {
                    intent.phase = .needsReconciliation; intent.updatedAt = .now
                    intent.lastDiagnostic = "DPKG 查询已确认，但 E8 对应 Package 记录/版本未完成一致性交接：\(handoff.diagnostic)"
                    try await jobs.updateDPKGIntent(intent)
                    reports.append(.init(jobID: intent.jobID, outcome: .indeterminate, diagnostic: intent.lastDiagnostic!)); continue
                }
                try await confirmCommitted(jobID: intent.jobID)
                intent.phase = .committed; intent.updatedAt = .now; intent.lastDiagnostic = "DPKG 状态与 intent 匹配，E8 权威完整扫描通过。"
                try await jobs.updateDPKGIntent(intent)
                reports.append(.init(jobID: intent.jobID, outcome: .committed, diagnostic: intent.lastDiagnostic!))
            case .rolledBack:
                try await requireReconciliation(jobID: intent.jobID, code: "DPKG_RECOVERY_CONFIRMED_ROLLBACK")
                try await confirmRolledBack(jobID: intent.jobID)
                intent.phase = .rolledBack; intent.updatedAt = .now; intent.lastDiagnostic = observed.diagnostic
                try await jobs.updateDPKGIntent(intent)
                reports.append(.init(jobID: intent.jobID, outcome: .rolledBack, diagnostic: observed.diagnostic))
            case .indeterminate(let reason):
                intent.phase = .needsReconciliation; intent.updatedAt = .now; intent.lastDiagnostic = reason + "；" + observed.diagnostic
                try await jobs.updateDPKGIntent(intent); try await requireReconciliation(jobID: intent.jobID, code: "DPKG_STATE_INDETERMINATE")
                reports.append(.init(jobID: intent.jobID, outcome: .indeterminate, diagnostic: intent.lastDiagnostic!))
            }
        }
        return reports
    }

    private func requireReconciliation(jobID: InstallJobID, code: String) async throws {
        guard let job = try await jobs.find(jobID), job.state != .needsReconciliation,
              job.state != .completed, job.state != .failedRolledBack else { return }
        _ = try await jobs.apply(.reconciliationRequired(code: code), to: jobID)
    }
    private func confirmCommitted(jobID: InstallJobID) async throws {
        if try await jobs.find(jobID)?.state != .needsReconciliation { try await requireReconciliation(jobID: jobID, code: "DPKG_RECOVERY_COMMIT") }
        if try await jobs.find(jobID)?.state == .needsReconciliation { _ = try await jobs.apply(.reconciliationConfirmedCommitted, to: jobID) }
    }
    private func confirmRolledBack(jobID: InstallJobID) async throws {
        if try await jobs.find(jobID)?.state != .needsReconciliation { try await requireReconciliation(jobID: jobID, code: "DPKG_RECOVERY_ROLLBACK") }
        if try await jobs.find(jobID)?.state == .needsReconciliation { _ = try await jobs.apply(.reconciliationConfirmedRolledBack, to: jobID) }
    }
}

public enum DPKGRecoveryOutcome: String, Codable, Sendable { case committed, rolledBack, indeterminate, alreadyCommitted }
public struct DPKGRecoveryReport: Codable, Equatable, Sendable {
    public let jobID: InstallJobID
    public let outcome: DPKGRecoveryOutcome
    public let diagnostic: String
    public init(jobID: InstallJobID, outcome: DPKGRecoveryOutcome, diagnostic: String) { self.jobID = jobID; self.outcome = outcome; self.diagnostic = diagnostic }
}


public enum DPKGRecoveryClassification: Equatable, Sendable { case committed, rolledBack, indeterminate(String) }
public enum DPKGRecoveryClassifier {
    /// Pure operation-specific reconciliation. It deliberately requires exact version evidence.
    public static func classify(intent: DPKGExecutionIntent, observed: E6DPKGInstallResult) -> DPKGRecoveryClassification {
        guard observed.packageIdentifier.caseInsensitiveCompare(intent.packageIdentifier) == .orderedSame else {
            return .indeterminate("dpkg-query Package ID 与持久化 intent 不匹配。")
        }
        // Legacy intents have no routing snapshot and remain recoverable through the
        // operation/version proof below. New intents must carry a self-consistent E1/E7 seal.
        if intent.routingDecisionDigest != nil {
            let validDigest = intent.routingDecisionDigest?.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil
            let validSource = intent.e1SourceSHA256?.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil
            let validArtifact = intent.executionArtifactSHA256?.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil
            let validBusiness = intent.sourceBusinessType == .plugin || intent.sourceBusinessType == .software
            let validRoute = intent.sourceIntegrity == .complete && validBusiness &&
                intent.e7InstallationOwner == .dpkgPackage &&
                (intent.e7Action == .installOriginalWithDPKG || intent.e7Action == .installConvertedDEBWithDPKG)
            let e1BatchIsConsistent: Bool
            if intent.e1BatchIdentifier == nil && intent.e1AnalysisDigest == nil {
                e1BatchIsConsistent = true // legacy single-DEB routing decision
            } else {
                e1BatchIsConsistent = !(intent.e1BatchIdentifier ?? "").isEmpty &&
                    intent.e1AnalysisDigest?.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil
            }
            let e7ProfileIsConsistent: Bool
            if intent.e7ProfileCapturedAt == nil && intent.e7DeploymentPreflight == nil && intent.e7AnalysisGate == nil {
                e7ProfileIsConsistent = true // pre-Build128 decision snapshot
            } else {
                e7ProfileIsConsistent = intent.e7ProfileCapturedAt != nil &&
                    intent.e7DeploymentPreflight == .candidate && intent.e7AnalysisGate == .allowed
            }
            guard validDigest, validSource, validArtifact, validRoute, e1BatchIsConsistent, e7ProfileIsConsistent,
                  intent.debSHA256?.caseInsensitiveCompare(intent.executionArtifactSHA256 ?? "") == .orderedSame else {
                return .indeterminate("持久化的 E1 完整性/业务分类或 E7 DPKG 决策摘要缺失、不一致或无效。")
            }
        }
        switch intent.operation {
        case .install, .update, .reinstall:
            if observed.state == .installed && observed.installedVersion == intent.requestedVersion { return .committed }
            if observed.state == .installed, let previous = intent.previousVersion, observed.installedVersion == previous { return .rolledBack }
            if observed.state == .notInstalled && intent.operation == .install && intent.previousVersion == nil { return .rolledBack }
            return .indeterminate("安装类操作未能证明目标版本已提交或原版本保持不变。")
        case .uninstall:
            if observed.state == .notInstalled { return .committed }
            if observed.state == .installed, let previous = intent.previousVersion, observed.installedVersion == previous { return .rolledBack }
            return .indeterminate("卸载操作未能证明包已移除或原版本保持不变。")
        default: return .indeterminate("Intent 操作类型不是 DPKG package lifecycle。")
        }
    }
}


/// Verifies the concrete E8 DPKG package row after an authoritative, complete scan.
/// A successful dpkg-query result alone is not treated as an E8 inventory handoff.
public struct DPKGInventoryHandoffResult: Equatable, Sendable {
    public let isConsistent: Bool
    public let diagnostic: String
    public init(isConsistent: Bool, diagnostic: String) { self.isConsistent = isConsistent; self.diagnostic = diagnostic }
}

public enum DPKGInventoryHandoffVerifier {
    public static func verify(intent: DPKGExecutionIntent, packages: [InventoryDPKGPackage]) -> DPKGInventoryHandoffResult {
        let matches = packages.filter { $0.packageIdentifier.caseInsensitiveCompare(intent.packageIdentifier) == .orderedSame }
        switch intent.operation {
        case .install, .update, .reinstall:
            let installed = matches.filter { $0.currentState == .installed }
            guard installed.count == 1, let row = installed.first else {
                return .init(isConsistent: false, diagnostic: "E8 中匹配的已安装 Package 记录数量为 \(installed.count)，预期恰好 1 条。")
            }
            guard row.version == intent.requestedVersion else {
                return .init(isConsistent: false, diagnostic: "E8 版本 \(row.version ?? "<nil>") 与目标版本 \(intent.requestedVersion) 不一致。")
            }
            if let architecture = intent.architecture, !architecture.isEmpty,
               row.architecture.caseInsensitiveCompare(architecture) != .orderedSame {
                return .init(isConsistent: false, diagnostic: "E8 架构 \(row.architecture) 与目标架构 \(architecture) 不一致。")
            }
            return .init(isConsistent: true, diagnostic: "E8 已存在唯一且版本/架构匹配的已安装 Package 记录。")
        case .uninstall:
            guard !matches.contains(where: { $0.currentState == .installed }) else {
                return .init(isConsistent: false, diagnostic: "卸载后 E8 仍存在已安装状态的同一 Package。")
            }
            return .init(isConsistent: true, diagnostic: "E8 不再将该 Package 标记为已安装。")
        default:
            return .init(isConsistent: false, diagnostic: "Intent 操作类型不是 DPKG Package 生命周期操作。")
        }
    }
}
