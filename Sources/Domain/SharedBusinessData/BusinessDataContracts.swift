import Foundation

/// Logical ownership domains. These are not required to map one-to-one to SQLite files.
public enum BusinessDataDomain: String, CaseIterable, Codable, Sendable, Identifiable {
    case e1InputProcessing = "E1"
    case e2Conversion = "E2"
    case e3PluginAnalysis = "E3"
    case e4ApplicationAnalysis = "E4"
    case e5CompatibilityConfiguration = "E5"
    case e6InstallationDeployment = "E6"
    case e7EnvironmentManagement = "E7"
    case e8Inventory = "E8"
    case e9Repository = "E9"
    public var id: String { rawValue }
}

/// Stable names for business data that a domain deliberately publishes. Internal tables and
/// implementation models are not implicitly part of this contract.
public enum SharedBusinessRecordKind: String, CaseIterable, Codable, Sendable {
    case inputIdentity = "input.identity"
    case payloadExtraction = "input.payload-extraction"
    case inputAnalysis = "input.analysis"
    case conversionResult = "conversion.result"
    case pluginIdentity = "plugin.identity"
    case pluginAnalysis = "plugin.analysis"
    case pluginAdmission = "plugin.admission"
    case applicationTarget = "application.target"
    case applicationRelationship = "application.relationship"
    case plistGeneration = "plist.generation"
    case filterConfiguration = "plist.configuration"
    case installationReceipt = "installation.receipt"
    case deploymentState = "installation.deployment-state"
    case managedPackageIdentity = "installation.managed-package"
    case environmentProfile = "environment.profile"
    case injectionFramework = "environment.framework"
    case inventoryPackage = "inventory.package"
    case inventoryPlugin = "inventory.plugin"
    case inventoryComponent = "inventory.component"
    case inventoryApplication = "inventory.application"
    case inventoryUserPolicy = "inventory.user-policy"
    case inventorySnapshot = "inventory.snapshot"
    case inventoryPrivateSettings = "inventory.private-settings"
    case inventoryFilterPolicyBaseline = "inventory.filter-policy-baseline"
    case inventoryFilterPolicyState = "inventory.filter-policy-state"
    case repositoryDefinition = "repository.definition"
    case remoteCatalogPackage = "repository.catalog-package"
    case localPackageAssociation = "repository.local-association"

    public var owner: BusinessDataDomain {
        switch self {
        case .inputIdentity, .payloadExtraction, .inputAnalysis: return .e1InputProcessing
        case .conversionResult: return .e2Conversion
        case .pluginIdentity, .pluginAnalysis, .pluginAdmission: return .e3PluginAnalysis
        case .applicationTarget, .applicationRelationship: return .e4ApplicationAnalysis
        case .plistGeneration, .filterConfiguration: return .e5CompatibilityConfiguration
        case .installationReceipt, .deploymentState, .managedPackageIdentity: return .e6InstallationDeployment
        case .environmentProfile, .injectionFramework: return .e7EnvironmentManagement
        case .inventoryPackage, .inventoryPlugin, .inventoryComponent, .inventoryApplication, .inventoryUserPolicy,
             .inventorySnapshot, .inventoryPrivateSettings, .inventoryFilterPolicyBaseline, .inventoryFilterPolicyState: return .e8Inventory
        case .repositoryDefinition, .remoteCatalogPackage, .localPackageAssociation: return .e9Repository
        }
    }
}

public struct BusinessDataContractDescriptor: Codable, Equatable, Sendable, Identifiable {
    public let kind: SharedBusinessRecordKind
    public let owner: BusinessDataDomain
    public let schemaVersion: Int
    public let description: String
    public var id: String { kind.rawValue }

    public init(kind: SharedBusinessRecordKind, schemaVersion: Int = 1, description: String) {
        self.kind = kind; self.owner = kind.owner; self.schemaVersion = schemaVersion
        self.description = description
    }
}

public enum BusinessDataContractCatalog {
    public static let descriptors: [BusinessDataContractDescriptor] = [
        .init(kind: .inputIdentity, description: "E1 input object identity and immutable source facts"),
        .init(kind: .payloadExtraction, description: "E1 extracted payload manifest and extraction provenance"),
        .init(kind: .inputAnalysis, description: "Complete E1 business analysis result, classification, integrity and component evidence bound to the accepted manifest digest"),
        .init(kind: .conversionResult, description: "E2 conversion outcome and produced artifact identity"),
        .init(kind: .pluginIdentity, description: "E3 canonical Plugin identity and component association"),
        .init(kind: .pluginAnalysis, description: "E3 published Plugin analysis result"),
        .init(kind: .pluginAdmission, description: "E3 Plugin admission assessment; not a BIC technical conclusion"),
        .init(kind: .applicationTarget, description: "E4 APP, executable, framework and extension target facts"),
        .init(kind: .applicationRelationship, description: "E4 target and application relationship facts"),
        .init(kind: .plistGeneration, description: "E5 Plist generation provenance and output identity"),
        .init(kind: .filterConfiguration, description: "E5 published Filter configuration association"),
        .init(kind: .installationReceipt, description: "E6 authoritative deployment receipt"),
        .init(kind: .deploymentState, description: "E6 deployment lifecycle state"),
        .init(kind: .managedPackageIdentity, description: "E6 authoritative Managed Package identity and source provenance for cross-business read-only consumers"),
        .init(kind: .environmentProfile, description: "E7 environment profile projection"),
        .init(kind: .injectionFramework, description: "E7 injection framework capability projection"),
        .init(kind: .inventoryPackage, description: "E8 authoritative Package inventory projection"),
        .init(kind: .inventoryPlugin, description: "E8 authoritative Plugin inventory projection"),
        .init(kind: .inventoryComponent, description: "E8 authoritative Component inventory projection"),
        .init(kind: .inventoryApplication, description: "E8 authoritative APP inventory projection"),
        .init(kind: .inventoryUserPolicy, description: "E8 published effective Package/Plugin policy projection for business consumers"),
        .init(kind: .inventorySnapshot, description: "E8 atomic logical snapshot commit marker and expected entity identities"),
        .init(kind: .inventoryPrivateSettings, description: "E8 published business preferences and settings projection"),
        .init(kind: .inventoryFilterPolicyBaseline, description: "E8 authoritative Filter baseline projection"),
        .init(kind: .inventoryFilterPolicyState, description: "E8 Filter deployment desired/applied state projection"),
        .init(kind: .repositoryDefinition, description: "E9 repository definition and trust metadata"),
        .init(kind: .remoteCatalogPackage, description: "E9 remote catalog package metadata"),
        .init(kind: .localPackageAssociation, description: "E9 local-to-remote package association")
    ]

    public static func descriptor(for kind: SharedBusinessRecordKind) -> BusinessDataContractDescriptor? {
        descriptors.first { $0.kind == kind }
    }

    public static func publishedKinds(ownedBy domain: BusinessDataDomain) -> [SharedBusinessRecordKind] {
        descriptors.filter { $0.owner == domain }.map(\.kind)
    }
}

public struct BusinessDataProvenance: Codable, Equatable, Sendable {
    public let producer: BusinessDataDomain
    public let producerComponent: String
    public let sourceRecordIDs: [String]
    public let correlationID: String?
    public init(producer: BusinessDataDomain, producerComponent: String,
                sourceRecordIDs: [String] = [], correlationID: String? = nil) {
        self.producer = producer; self.producerComponent = producerComponent
        self.sourceRecordIDs = sourceRecordIDs; self.correlationID = correlationID
    }
}

/// Immutable published snapshot. `payload` is a versioned, domain-defined projection, not a
/// writable reference to the owner's internal aggregate or database row.
public struct SharedBusinessDataRecord: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let kind: SharedBusinessRecordKind
    public let owner: BusinessDataDomain
    public let entityID: String
    public let schemaVersion: Int
    public let revision: UInt64
    public let createdAt: Date
    public let updatedAt: Date
    public let provenance: BusinessDataProvenance
    public let payload: Data
    public let payloadSHA256: String

    public init(id: String, kind: SharedBusinessRecordKind, entityID: String, schemaVersion: Int,
                revision: UInt64, createdAt: Date, updatedAt: Date, provenance: BusinessDataProvenance,
                payload: Data) {
        self.id = id; self.kind = kind; self.owner = kind.owner; self.entityID = entityID
        self.schemaVersion = schemaVersion; self.revision = revision; self.createdAt = createdAt
        self.updatedAt = updatedAt; self.provenance = provenance; self.payload = payload
        self.payloadSHA256 = SHA256Digest.hex(payload)
    }

    public var hasValidIntegrity: Bool {
        !id.isEmpty && !entityID.isEmpty && revision > 0 && schemaVersion > 0 && !payload.isEmpty &&
        updatedAt >= createdAt && SHA256Digest.hex(payload) == payloadSHA256
    }
}

public struct SharedBusinessDataQuery: Codable, Equatable, Sendable {
    public let requester: BusinessDataDomain
    public let owner: BusinessDataDomain?
    public let kind: SharedBusinessRecordKind?
    public let entityID: String?
    public let minimumRevision: UInt64?
    public let includeHistory: Bool
    public let limit: Int
    /// Stable keyset cursor. Use the last record's updatedAt and id to request the next page.
    public let afterUpdatedAt: Date?
    public let afterRecordID: String?
    public init(requester: BusinessDataDomain, owner: BusinessDataDomain? = nil,
                kind: SharedBusinessRecordKind? = nil, entityID: String? = nil,
                minimumRevision: UInt64? = nil, includeHistory: Bool = false, limit: Int = 100,
                afterUpdatedAt: Date? = nil, afterRecordID: String? = nil) {
        self.requester = requester; self.owner = owner; self.kind = kind; self.entityID = entityID
        self.minimumRevision = minimumRevision; self.includeHistory = includeHistory
        self.limit = min(max(limit, 1), 10_000)
        self.afterUpdatedAt = afterUpdatedAt; self.afterRecordID = afterRecordID
        precondition((afterUpdatedAt == nil) == (afterRecordID == nil), "Both keyset cursor fields must be supplied together")
    }
}

public enum SharedBusinessDataError: Error, Equatable {
    case invalidContract
    case ownerMismatch
    case notPublished
    case integrityFailure
    case invalidQuery
}

/// Read port used by consumers. It must never expose owner-side mutation operations.
public protocol SharedBusinessDataReading: Sendable {
    func read(_ query: SharedBusinessDataQuery) async throws -> [SharedBusinessDataRecord]
}

/// Persistence port. Implementations must enforce owner-scoped publication and immutable revisions.
public protocol SharedBusinessDataStore: SharedBusinessDataReading {
    func publish(_ record: SharedBusinessDataRecord, as owner: BusinessDataDomain) async throws
}


/// Durable invalidation work item emitted atomically with a new owner projection revision.
/// It marks dependent business conclusions stale; it never mutates another domain's authority.
public struct SharedBusinessDataInvalidation: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let sourceOwner: BusinessDataDomain
    public let sourceKind: SharedBusinessRecordKind
    public let sourceEntityID: String
    public let sourceRevision: UInt64
    public let consumer: BusinessDataDomain
    public let reason: String
    public let createdAt: Date
    public var isAcknowledged: Bool
}

public protocol SharedBusinessDataLifecycleManaging: Sendable {
    func pendingInvalidations(for consumer: BusinessDataDomain, limit: Int) async throws -> [SharedBusinessDataInvalidation]
    func acknowledgeInvalidation(id: String, consumer: BusinessDataDomain) async throws
    func lifecycleIntegrityCheck() async throws -> Bool
}

/// A consumer-local durable handoff. Recording an event is not equivalent to completing
/// the domain's revalidation; it only guarantees that the domain can resume that work.
public protocol BusinessDataInvalidationRecording: Sendable {
    func record(_ event: SharedBusinessDataInvalidation) async throws
    func integrityCheck() async throws -> Bool
}

/// Result of comparing an invalidation's source revision with the currently published owner record.
/// A superseded event is still processed: it carries a historical change, while the snapshot
/// tells the consumer which newer revision must be considered.
public struct BusinessDataDependencyVerification: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable { case current, superseded, missing, integrityFailure }
    public let eventID: String
    public let consumer: BusinessDataDomain
    public let sourceOwner: BusinessDataDomain
    public let sourceKind: SharedBusinessRecordKind
    public let sourceEntityID: String
    public let eventRevision: UInt64
    public let observedRevision: UInt64?
    public let state: State
    public let verifiedAt: Date

    public init(event: SharedBusinessDataInvalidation, observedRevision: UInt64?, state: State, verifiedAt: Date = Date()) {
        self.eventID = event.id; self.consumer = event.consumer; self.sourceOwner = event.sourceOwner
        self.sourceKind = event.sourceKind; self.sourceEntityID = event.sourceEntityID
        self.eventRevision = event.sourceRevision; self.observedRevision = observedRevision
        self.state = state; self.verifiedAt = verifiedAt
    }
}

/// Optional second-stage consumer port. The invalidation receipt is only a durable handoff;
/// completion is recorded separately after the consumer-owned recovery use case commits.
public protocol BusinessDataRecoveryOutcomeRecording: Sendable {
    func recordRecoveryOutcome(eventID: String, outcome: BusinessDataRecoveryOutcome) async throws
}

public protocol BusinessDataRecoveryStateRecording: BusinessDataDependencyVerificationRecording, BusinessDataRecoveryOutcomeRecording {}

public protocol BusinessDataDependencyVerificationRecording: BusinessDataInvalidationRecording {
    func record(_ event: SharedBusinessDataInvalidation, verification: BusinessDataDependencyVerification) async throws
}

public extension BusinessDataDependencyVerificationRecording {
    func record(_ event: SharedBusinessDataInvalidation, verification: BusinessDataDependencyVerification) async throws {
        try await record(event)
    }
}
