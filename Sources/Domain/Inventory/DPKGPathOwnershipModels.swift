import Foundation

public enum DPKGPathOwnershipState: String, Codable, Sendable { case clear, conflict, indeterminate }

public struct DPKGPathOwnershipReport: Codable, Equatable, Sendable {
    public let state: DPKGPathOwnershipState
    public let checkedPathCount: Int
    public let claimedPaths: [String]
    public let diagnostics: [String]
    public var isClear: Bool { state == .clear }
    public init(state: DPKGPathOwnershipState, checkedPathCount: Int, claimedPaths: [String] = [], diagnostics: [String] = []) {
        self.state = state; self.checkedPathCount = checkedPathCount
        self.claimedPaths = Array(Set(claimedPaths)).sorted(); self.diagnostics = diagnostics
    }
}

public protocol DPKGPathOwnershipInspecting: Sendable {
    func inspect(paths: [String], environment: DeviceEnvironmentSnapshot) async -> DPKGPathOwnershipReport
}
