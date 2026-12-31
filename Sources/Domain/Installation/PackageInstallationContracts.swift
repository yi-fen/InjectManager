import Foundation

public protocol E6PackageDeploymentUseCase: Sendable {
    func deploy(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt
}
