import Foundation

public struct UnavailableSystemWriteAdapter: E6SystemWritePort {
    public init() {}
    public func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        throw SystemWriteAdapterError.unavailable("Persona99 / target jailbreak environment adapter has not been device-verified")
    }
}
public enum SystemWriteAdapterError: Error, LocalizedError {
    case unavailable(String)
    public var errorDescription: String? { if case .unavailable(let reason) = self { return reason }; return nil }
}
