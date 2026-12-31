import Foundation

/// E6 package-deployment business contract. This port describes an E6 deployment plan;
/// it is not the global privileged-execution boundary. E1-E9 Application use cases may use
/// the shared Persona99 Execution Core for their own authorized filesystem/DPKG/environment work.
public protocol E6SystemWritePort: Sendable {
    func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt
}
public struct E6DeploymentPlan: Codable, Equatable, Sendable {
    public let jobID: InstallJobID
    public let packageIdentity: String
    public let operations: [E6FileOperation]
    /// Immutable plugin identity snapshot. Empty is retained only for legacy/non-plugin plans.
    public let pluginIdentityDescriptors: [ManagedPluginIdentityDescriptor]
    public init(jobID: InstallJobID, packageIdentity: String, operations: [E6FileOperation],
                pluginIdentityDescriptors: [ManagedPluginIdentityDescriptor] = []) {
        self.jobID = jobID; self.packageIdentity = packageIdentity; self.operations = operations
        self.pluginIdentityDescriptors = pluginIdentityDescriptors.sorted { $0.pluginIdentifier < $1.pluginIdentifier }
    }
    private enum CodingKeys: String, CodingKey { case jobID, packageIdentity, operations, pluginIdentityDescriptors }
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        jobID = try values.decode(InstallJobID.self, forKey: .jobID)
        packageIdentity = try values.decode(String.self, forKey: .packageIdentity)
        operations = try values.decode([E6FileOperation].self, forKey: .operations)
        pluginIdentityDescriptors = (try values.decodeIfPresent([ManagedPluginIdentityDescriptor].self, forKey: .pluginIdentityDescriptors) ?? []).sorted { $0.pluginIdentifier < $1.pluginIdentifier }
    }
    public func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(jobID, forKey: .jobID); try values.encode(packageIdentity, forKey: .packageIdentity)
        try values.encode(operations, forKey: .operations); try values.encode(pluginIdentityDescriptors, forKey: .pluginIdentityDescriptors)
    }
}
public enum E6FileOperationKind: String, Codable, Sendable { case install, replaceExisting }
public enum E6DestinationKind: String, Codable, Sendable { case relativeToInjectionRoot, absoluteVerified }
public struct E6FileOperation: Codable, Equatable, Sendable {
    public let destinationPath: String
    public let destinationKind: E6DestinationKind
    public let artifactReference: String
    public let expectedSHA256: String
    public let operationKind: E6FileOperationKind
    /// Required for compare-and-swap replacement; E6 must reject if current bytes differ.
    public let expectedCurrentSHA256: String?

    public init(relativeDestination: String, artifactReference: String, expectedSHA256: String,
                operationKind: E6FileOperationKind = .install, expectedCurrentSHA256: String? = nil) {
        self.destinationPath = relativeDestination
        self.destinationKind = .relativeToInjectionRoot
        self.artifactReference = artifactReference
        self.expectedSHA256 = expectedSHA256
        self.operationKind = operationKind
        self.expectedCurrentSHA256 = expectedCurrentSHA256
    }

    public init(absoluteVerifiedDestination: String, artifactReference: String, expectedSHA256: String,
                operationKind: E6FileOperationKind, expectedCurrentSHA256: String? = nil) {
        self.destinationPath = absoluteVerifiedDestination
        self.destinationKind = .absoluteVerified
        self.artifactReference = artifactReference
        self.expectedSHA256 = expectedSHA256
        self.operationKind = operationKind
        self.expectedCurrentSHA256 = expectedCurrentSHA256
    }
}
public struct E6DeploymentArtifactReceipt: Codable, Equatable, Sendable {
    public let destinationPath: String
    public let backupPath: String?
    public let previousSHA256: String?
    public let installedSHA256: String
}
public struct E6DeploymentReceipt: Codable, Equatable, Sendable {
    public let transactionID: String
    public let completedOperationCount: Int
    public let backupDirectory: String?
    public let verifiedSHA256: [String]
    public let artifacts: [E6DeploymentArtifactReceipt]
    public init(transactionID: String, completedOperationCount: Int,
                backupDirectory: String? = nil, verifiedSHA256: [String] = [],
                artifacts: [E6DeploymentArtifactReceipt] = []) {
        self.transactionID = transactionID; self.completedOperationCount = completedOperationCount
        self.backupDirectory = backupDirectory; self.verifiedSHA256 = verifiedSHA256; self.artifacts = artifacts
    }
}

/// Optional transactional rollback capability. An adapter that cannot prove safe rollback must not conform.
public protocol E6DeploymentRollbackPort: Sendable {
    func rollback(_ receipt: E6DeploymentReceipt) throws
}

public protocol E6ManagedPackageRegistrationPort: Sendable {
    func registerInstalledManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                         receipt: ManagedInstallReceipt) async throws
}


public struct E6DPKGInstallRequest: Codable, Equatable, Sendable {
    public let stagedDEBPath: String
    public let sha256: String
    public let packageIdentifier: String
    public let version: String
    public let architecture: String?
    public init(stagedDEBPath: String, sha256: String, packageIdentifier: String, version: String, architecture: String? = nil) {
        self.stagedDEBPath = stagedDEBPath; self.sha256 = sha256.lowercased()
        self.packageIdentifier = packageIdentifier; self.version = version; self.architecture = architecture
    }
}
public enum E6DPKGInstallState: String, Codable, Sendable { case installed, notInstalled, failed, pendingReconciliation, unavailable }
public struct E6DPKGInstallResult: Codable, Equatable, Sendable {
    public let state: E6DPKGInstallState
    public let packageIdentifier: String
    public let requestedVersion: String
    public let installedVersion: String?
    public let diagnostic: String
}
/// DPKG package lifecycle remains an E6 business operation. The underlying Persona99
/// execution foundation is shared; this protocol does not reserve that foundation for E6.
public protocol E6DPKGPackageManagerPort: Sendable {
    func install(_ request: E6DPKGInstallRequest) async throws -> E6DPKGInstallResult
    func query(packageIdentifier: String) async throws -> E6DPKGInstallResult
    func remove(packageIdentifier: String, purge: Bool) async throws -> E6DPKGInstallResult
}

public extension E6DPKGPackageManagerPort {
    func remove(packageIdentifier: String, purge: Bool) async throws -> E6DPKGInstallResult {
        .init(state: .unavailable, packageIdentifier: packageIdentifier, requestedVersion: "", installedVersion: nil, diagnostic: "当前 E6 DPKG Adapter 未实现受控卸载；未执行任何系统写入。")
    }
}


/// Optional per-file progress contract. Implementations must emit `completed` only after
/// the destination has been read back and verified against the operation digest.
public enum E6FileOperationProgressState: String, Codable, Sendable { case started, completed }
public struct E6FileOperationProgress: Codable, Equatable, Sendable {
    public let index: Int
    public let state: E6FileOperationProgressState
    public let destinationPath: String
    public let expectedSHA256: String
    public let observedSHA256: String?
    public let backupPath: String?
    public let previousSHA256: String?
    public init(index: Int, state: E6FileOperationProgressState, operation: E6FileOperation,
                observedSHA256: String? = nil, backupPath: String? = nil, previousSHA256: String? = nil) {
        self.index = index; self.state = state; self.destinationPath = operation.destinationPath
        self.expectedSHA256 = operation.expectedSHA256; self.observedSHA256 = observedSHA256
        self.backupPath = backupPath; self.previousSHA256 = previousSHA256
    }
}
public protocol E6IncrementalSystemWritePort: E6SystemWritePort {
    func execute(_ plan: E6DeploymentPlan, onProgress: @escaping @Sendable (E6FileOperationProgress) async throws -> Void) async throws -> E6DeploymentReceipt
}

public enum E6RollbackProgressState: String, Codable, Sendable { case started, completed }
public struct E6RollbackProgress: Codable, Equatable, Sendable {
    public let index: Int
    public let state: E6RollbackProgressState
    public let artifact: E6DeploymentArtifactReceipt
    public init(index: Int, state: E6RollbackProgressState, artifact: E6DeploymentArtifactReceipt) {
        self.index = index; self.state = state; self.artifact = artifact
    }
}
/// Required for crash-observable rollback. Implementations persist no state themselves; the
/// Application layer durably records each started/completed event before proceeding.
public protocol E6IncrementalDeploymentRollbackPort: Sendable {
    func rollback(_ receipt: E6DeploymentReceipt,
        onProgress: @escaping @Sendable (E6RollbackProgress) async throws -> Void) async throws
}
