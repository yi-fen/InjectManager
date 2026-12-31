import Foundation

public enum E6LifecycleOperation: String, Codable, Sendable { case install, update, uninstall, restore }
public enum E6LifecycleJournalState: String, Codable, Sendable { case prepared, executing, inventoryCommitPending, committed, rollbackRequired, rolledBack, failed, reconciliationRequired }
public enum E6FileCheckpointState: String, Codable, Sendable { case intentPersisted, executing, completed, needsReconciliation }
public struct E6FileOperationCheckpoint: Codable, Equatable, Sendable {
    public let index: Int
    public let destinationPath: String
    public let expectedSHA256: String
    public let operationKind: E6FileOperationKind
    public var state: E6FileCheckpointState
    public var observedSHA256: String?
    public var backupPath: String?
    public var previousSHA256: String?
    public init(index: Int, operation: E6FileOperation, state: E6FileCheckpointState = .intentPersisted,
                observedSHA256: String? = nil, backupPath: String? = nil, previousSHA256: String? = nil) {
        self.index = index; self.destinationPath = operation.destinationPath; self.expectedSHA256 = operation.expectedSHA256
        self.operationKind = operation.operationKind; self.state = state; self.observedSHA256 = observedSHA256
        self.backupPath = backupPath; self.previousSHA256 = previousSHA256
    }
}
public struct E6LifecycleJournalEntry: Codable, Equatable, Sendable {
    public let journalID: String
    public let packageIdentifier: String
    public let operation: E6LifecycleOperation
    public var state: E6LifecycleJournalState
    public let createdAt: Date
    public var updatedAt: Date
    public var deploymentReceipt: E6DeploymentReceipt?
    public var diagnostic: String?
    public var deploymentPlan: E6DeploymentPlan?
    public var fileCheckpoints: [E6FileOperationCheckpoint]?
    /// Durable E6/E8 registration intent. These values let an explicitly confirmed recovery
    /// finish registration after a crash between file deployment and repository commits.
    public var managedPackageRecord: ManagedPackageRecord?
    public var managedPackageManifest: ManagedPackageManifest?
    public var managedInstallReceipt: ManagedInstallReceipt?
    public init(journalID: String = UUID().uuidString, packageIdentifier: String, operation: E6LifecycleOperation,
                state: E6LifecycleJournalState = .prepared, createdAt: Date = Date(), updatedAt: Date = Date(),
                deploymentReceipt: E6DeploymentReceipt? = nil, diagnostic: String? = nil,
                deploymentPlan: E6DeploymentPlan? = nil, fileCheckpoints: [E6FileOperationCheckpoint]? = nil,
                managedPackageRecord: ManagedPackageRecord? = nil,
                managedPackageManifest: ManagedPackageManifest? = nil,
                managedInstallReceipt: ManagedInstallReceipt? = nil) {
        self.journalID = journalID; self.packageIdentifier = packageIdentifier; self.operation = operation
        self.state = state; self.createdAt = createdAt; self.updatedAt = updatedAt
        self.deploymentReceipt = deploymentReceipt; self.diagnostic = diagnostic
        self.deploymentPlan = deploymentPlan; self.fileCheckpoints = fileCheckpoints
        self.managedPackageRecord = managedPackageRecord
        self.managedPackageManifest = managedPackageManifest
        self.managedInstallReceipt = managedInstallReceipt
    }
}
public protocol E6LifecycleJournalStore: Sendable {
    func save(_ entry: E6LifecycleJournalEntry) async throws
    func loadUnfinished() async throws -> [E6LifecycleJournalEntry]
    func loadAll() async throws -> [E6LifecycleJournalEntry]
    func load(journalID: String) async throws -> E6LifecycleJournalEntry?
}
public extension E6LifecycleJournalStore {
    func loadAll() async throws -> [E6LifecycleJournalEntry] { try await loadUnfinished() }
}
