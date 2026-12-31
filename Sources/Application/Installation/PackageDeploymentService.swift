import Foundation

/// E6 package-deployment use case. This is one consumer of the shared Persona99 execution
/// foundation, not an exclusive gateway for all privileged system operations.
public struct E6PackageDeploymentService: E6PackageDeploymentUseCase, Sendable {
    private let writer: any E6SystemWritePort
    public init(writer: any E6SystemWritePort) { self.writer = writer }
    public func deploy(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt { try await writer.execute(plan) }
    public func deploy(_ plan: E6DeploymentPlan, onProgress: @escaping @Sendable (E6FileOperationProgress) async throws -> Void) async throws -> E6DeploymentReceipt {
        guard let incremental = writer as? any E6IncrementalSystemWritePort else {
            return try await writer.execute(plan)
        }
        return try await incremental.execute(plan, onProgress: onProgress)
    }
    public func rollback(_ receipt: E6DeploymentReceipt) throws {
        guard let rollback = writer as? any E6DeploymentRollbackPort else {
            throw SystemWriteAdapterError.unavailable("当前 E6 Adapter 未声明可验证的事务回滚能力。")
        }
        try rollback.rollback(receipt)
    }
    public func rollback(_ receipt: E6DeploymentReceipt,
        onProgress: @escaping @Sendable (E6RollbackProgress) async throws -> Void) async throws {
        guard let rollback = writer as? any E6IncrementalDeploymentRollbackPort else {
            throw SystemWriteAdapterError.unavailable("当前 E6 Adapter 未提供逐文件持久化回滚进度；拒绝执行不可观测卸载。")
        }
        try await rollback.rollback(receipt, onProgress: onProgress)
    }
}
