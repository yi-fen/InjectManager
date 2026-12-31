import Foundation

/// Read-only evidence collected after an interrupted multi-file Persona99 transaction.
/// Digests are observed through the shared Persona99 execution core; this model never writes files.
public struct Persona99FileRecoveryEvidence: Codable, Equatable, Sendable {
    public let index: Int
    public let destinationPath: String
    public let expectedNewSHA256: String
    public let expectedPreviousSHA256: String?
    public let observedDestinationSHA256: String?
    public let observedBackupSHA256: String?
    public let observedBackupPath: String?
    public init(index: Int, destinationPath: String, expectedNewSHA256: String,
                expectedPreviousSHA256: String?, observedDestinationSHA256: String?, observedBackupSHA256: String?,
                observedBackupPath: String? = nil) {
        self.index = index; self.destinationPath = destinationPath
        self.expectedNewSHA256 = expectedNewSHA256.lowercased()
        self.expectedPreviousSHA256 = expectedPreviousSHA256?.lowercased()
        self.observedDestinationSHA256 = observedDestinationSHA256?.lowercased()
        self.observedBackupSHA256 = observedBackupSHA256?.lowercased()
        self.observedBackupPath = observedBackupPath
    }
}

public enum Persona99FileRecoveryAction: String, Codable, Sendable {
    case alreadyAtOriginal, restoreBackup, removeInstalledFile, alreadyAtNewVersion, manualReconciliation
}

public struct Persona99FileRecoveryDecision: Codable, Equatable, Sendable {
    public let index: Int
    public let destinationPath: String
    public let action: Persona99FileRecoveryAction
    public let reason: String
}

public enum Persona99TransactionRecoveryOutcome: String, Codable, Sendable {
    case committedConsistent, preCommitConsistent, rollbackAvailable, partiallyApplied, manualReconciliation
}

public struct Persona99TransactionRecoveryAssessment: Codable, Equatable, Sendable {
    public let outcome: Persona99TransactionRecoveryOutcome
    public let decisions: [Persona99FileRecoveryDecision]
    public let isSafeForAutomaticMutation: Bool
    public let summary: String
}

/// Deterministic, evidence-only recovery classification. It intentionally does not execute
/// rollback or roll-forward; callers must persist the assessment and obtain an explicit decision.
public enum Persona99TransactionRecoveryPlanner {
    public static func assess(state: E6LifecycleJournalState,
                              evidence: [Persona99FileRecoveryEvidence]) -> Persona99TransactionRecoveryAssessment {
        guard !evidence.isEmpty,
              Set(evidence.map(\.index)).count == evidence.count,
              evidence.allSatisfy({ $0.expectedNewSHA256.count == 64 && $0.expectedNewSHA256.allSatisfy(\.isHexDigit) }) else {
            return .init(outcome: .manualReconciliation, decisions: [], isSafeForAutomaticMutation: false,
                         summary: "事务证据为空、索引重复或摘要格式无效；必须人工对账。")
        }

        if state == .committed || state == .inventoryCommitPending {
            let ordered = evidence.sorted { $0.index < $1.index }
            guard ordered.allSatisfy({ $0.observedDestinationSHA256 == $0.expectedNewSHA256 }) else {
                let decisions = ordered.map { item in
                    Persona99FileRecoveryDecision(index: item.index, destinationPath: item.destinationPath,
                        action: .manualReconciliation, reason: "提交阶段目标摘要与事务新版本不一致。")
                }
                return .init(outcome: .manualReconciliation, decisions: decisions, isSafeForAutomaticMutation: false,
                             summary: "提交阶段事务存在文件摘要不一致；禁止自动回滚或重放。")
            }
            let decisions = ordered.map { item in
                Persona99FileRecoveryDecision(index: item.index, destinationPath: item.destinationPath,
                    action: .alreadyAtNewVersion, reason: "目标摘要与已提交事务的新版本一致。")
            }
            return .init(outcome: .committedConsistent, decisions: decisions, isSafeForAutomaticMutation: false,
                         summary: "所有目标均与事务新版本摘要一致；可进入库存/Receipt 对账，不需要文件写入。")
        }

        let decisions = evidence.sorted { $0.index < $1.index }.map(decision)
        if decisions.contains(where: { $0.action == .manualReconciliation }) {
            return .init(outcome: .manualReconciliation, decisions: decisions, isSafeForAutomaticMutation: false,
                         summary: "至少一个目标文件与新版本、旧版本及可信备份均不匹配；禁止自动覆盖或删除。")
        }
        let allOriginal = decisions.allSatisfy { $0.action == .alreadyAtOriginal }
        if allOriginal {
            return .init(outcome: .preCommitConsistent, decisions: decisions, isSafeForAutomaticMutation: false,
                         summary: "所有目标均保持事务前状态；可确认事务未应用，不需要文件写入。")
        }
        let rollbackActions = decisions.allSatisfy {
            $0.action == .alreadyAtOriginal || $0.action == .restoreBackup || $0.action == .removeInstalledFile
        }
        if rollbackActions {
            return .init(outcome: .rollbackAvailable, decisions: decisions, isSafeForAutomaticMutation: false,
                         summary: "文件状态可由可信旧摘要/备份解释；具备受控回滚证据，但本评估不自动执行回滚。")
        }
        return .init(outcome: .partiallyApplied, decisions: decisions, isSafeForAutomaticMutation: false,
                     summary: "事务只完成部分文件操作；需要逐项审核恢复证据。")
    }

    private static func decision(_ item: Persona99FileRecoveryEvidence) -> Persona99FileRecoveryDecision {
        let current = item.observedDestinationSHA256
        let old = item.expectedPreviousSHA256
        if current == item.expectedNewSHA256 {
            if let old {
                if item.observedBackupSHA256 == old {
                    return .init(index: item.index, destinationPath: item.destinationPath, action: .restoreBackup,
                                 reason: "目标是新版本，且备份摘要与预期旧版本一致。")
                }
                return .init(index: item.index, destinationPath: item.destinationPath, action: .manualReconciliation,
                             reason: "目标是新版本，但缺少匹配的旧版本备份。")
            }
            return .init(index: item.index, destinationPath: item.destinationPath, action: .removeInstalledFile,
                         reason: "目标是本事务新建文件；回滚时只能在摘要仍匹配时删除。")
        }
        if let old, current == old {
            return .init(index: item.index, destinationPath: item.destinationPath, action: .alreadyAtOriginal,
                         reason: "目标摘要仍是事务前版本。")
        }
        if old == nil && current == nil {
            return .init(index: item.index, destinationPath: item.destinationPath, action: .alreadyAtOriginal,
                         reason: "事务前目标不存在，当前仍不存在。")
        }
        if current == nil, let old, item.observedBackupSHA256 == old {
            return .init(index: item.index, destinationPath: item.destinationPath, action: .restoreBackup,
                         reason: "目标缺失，但存在摘要匹配的事务前备份。")
        }
        return .init(index: item.index, destinationPath: item.destinationPath, action: .manualReconciliation,
                     reason: "当前目标摘要不匹配事务前后版本，可能存在外部修改或证据缺失。")
    }
}
