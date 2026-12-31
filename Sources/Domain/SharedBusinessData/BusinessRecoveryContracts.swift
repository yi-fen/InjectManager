import Foundation

/// A dependency is identified by its published owner/kind/entity tuple. The revision and digest
/// are captured at request creation and must be rechecked immediately before an owner commits.
public struct BusinessDataDependencyReference: Codable, Equatable, Hashable, Sendable {
    public let owner: BusinessDataDomain
    public let kind: SharedBusinessRecordKind
    public let entityID: String
    public init(owner: BusinessDataDomain, kind: SharedBusinessRecordKind, entityID: String) {
        self.owner = owner; self.kind = kind; self.entityID = entityID
    }
}

public struct BusinessDataDependencyBinding: Codable, Equatable, Sendable {
    public let reference: BusinessDataDependencyReference
    public let revision: UInt64
    public let payloadSHA256: String
    public let schemaVersion: Int
    public let recordID: String
    public init(reference: BusinessDataDependencyReference, record: SharedBusinessDataRecord) throws {
        guard record.owner == reference.owner, record.kind == reference.kind,
              record.entityID == reference.entityID, record.hasValidIntegrity else {
            throw SharedBusinessDataError.integrityFailure
        }
        self.reference = reference; self.revision = record.revision
        self.payloadSHA256 = record.payloadSHA256; self.schemaVersion = record.schemaVersion
        self.recordID = record.id
    }
}

public struct E3PluginAnalysisRecoveryRequest: Sendable {
    public let pluginIdentifier: String
    public let invalidationEventID: String
    public let dependencies: [BusinessDataDependencyBinding]
    public let binaryRequests: [BinaryAnalysisRequest]
    public init(pluginIdentifier: String, invalidationEventID: String,
                dependencies: [BusinessDataDependencyBinding], binaryRequests: [BinaryAnalysisRequest]) {
        self.pluginIdentifier = pluginIdentifier; self.invalidationEventID = invalidationEventID
        self.dependencies = dependencies; self.binaryRequests = binaryRequests
    }
}

public struct E4ApplicationAnalysisRecoveryRequest: Sendable {
    public let bundleIdentifier: String
    public let invalidationEventID: String
    public let dependencies: [BusinessDataDependencyBinding]
    public let binaryRequests: [BinaryAnalysisRequest]
    public init(bundleIdentifier: String, invalidationEventID: String,
                dependencies: [BusinessDataDependencyBinding], binaryRequests: [BinaryAnalysisRequest]) {
        self.bundleIdentifier = bundleIdentifier; self.invalidationEventID = invalidationEventID
        self.dependencies = dependencies; self.binaryRequests = binaryRequests
    }
}

public struct E5PlistValidationRecoveryRequest: Sendable {
    public let recordIdentifier: String
    public let targetBundleIdentifier: String
    public let invalidationEventID: String
    public let dependencies: [BusinessDataDependencyBinding]
    public init(recordIdentifier: String, targetBundleIdentifier: String, invalidationEventID: String,
                dependencies: [BusinessDataDependencyBinding]) {
        self.recordIdentifier = recordIdentifier; self.targetBundleIdentifier = targetBundleIdentifier
        self.invalidationEventID = invalidationEventID; self.dependencies = dependencies
    }
}

/// Typed owner-side ports. Implementations belong to E3/E4/E5 and must persist only through
/// their own repositories. Returning completed is a promise that the result was committed.
public protocol E3PluginAnalysisRecoveryExecuting: Sendable {
    func reanalyze(_ request: E3PluginAnalysisRecoveryRequest) async throws -> BusinessDataRecoveryOutcome
}
public protocol E4ApplicationAnalysisRecoveryExecuting: Sendable {
    func reanalyze(_ request: E4ApplicationAnalysisRecoveryRequest) async throws -> BusinessDataRecoveryOutcome
}
public protocol E5PlistValidationRecoveryExecuting: Sendable {
    func revalidate(_ request: E5PlistValidationRecoveryRequest) async throws -> BusinessDataRecoveryOutcome
}
