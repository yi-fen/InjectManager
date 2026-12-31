import Foundation

/// A repository-side adapter is bound to exactly one business owner. It publishes immutable,
/// versioned projections only after the owner's authoritative repository commit succeeds.
public struct BusinessDataRepositoryPublisherAdapter: Sendable {
    public let owner: BusinessDataDomain
    private let publisher: BusinessDataDomainPublisher

    public init(owner: BusinessDataDomain, publisher: BusinessDataDomainPublisher) {
        self.owner = owner
        self.publisher = publisher
    }

    public func publish<T: Encodable & Sendable>(kind: SharedBusinessRecordKind,
                                                  entityID: String,
                                                  revision: UInt64,
                                                  value: T,
                                                  sourceRecordIDs: [String] = [],
                                                  correlationID: String? = nil,
                                                  updatedAt: Date = .now) async throws {
        guard kind.owner == owner, let descriptor = BusinessDataContractCatalog.descriptor(for: kind) else {
            throw SharedBusinessDataError.ownerMismatch
        }
        let payload = try JSONEncoder.businessDataEncoder.encode(value)
        let record = SharedBusinessDataRecord(
            // The store retains history rows; record IDs therefore identify a specific revision.
            id: "\(kind.rawValue):\(entityID):r\(max(revision, 1))", kind: kind, entityID: entityID,
            schemaVersion: descriptor.schemaVersion, revision: max(revision, 1),
            createdAt: updatedAt, updatedAt: updatedAt,
            provenance: BusinessDataProvenance(producer: owner,
                producerComponent: "\(owner.rawValue).repository-adapter",
                sourceRecordIDs: sourceRecordIDs, correlationID: correlationID),
            payload: payload)
        try await publisher.publish(record)
    }
}

public extension JSONDecoder {
    static var businessDataDecoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .millisecondsSince1970
        return decoder
    }
}

public extension JSONEncoder {
    static var businessDataEncoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .millisecondsSince1970
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }
}

/// One adapter per E1-E9. These are logical adapters; they do not create nine physical databases.
public struct BusinessDataRepositoryAdapterRegistry: Sendable {
    private let adapters: [BusinessDataDomain: BusinessDataRepositoryPublisherAdapter]

    public init(publishers: [BusinessDataDomain: BusinessDataDomainPublisher]) {
        adapters = Dictionary(uniqueKeysWithValues: BusinessDataDomain.allCases.compactMap { owner in
            publishers[owner].map { (owner, BusinessDataRepositoryPublisherAdapter(owner: owner, publisher: $0)) }
        })
    }

    public func adapter(for owner: BusinessDataDomain) -> BusinessDataRepositoryPublisherAdapter? {
        adapters[owner]
    }

    public var coveredOwners: Set<BusinessDataDomain> { Set(adapters.keys) }
}

/// E8's canonical inventory repository remains authoritative. This adapter publishes only
/// post-commit read projections; it never writes inventory tables or controls inventory policy.
public struct E8InventoryRepositoryPublisher: Sendable {
    private let adapter: BusinessDataRepositoryPublisherAdapter
    public init(adapter: BusinessDataRepositoryPublisherAdapter) { self.adapter = adapter }

    public func publishCommittedSnapshot(applications: [InventoryApplication],
                                          plugins: [InventoryPlugin],
                                          dpkgPackages: [InventoryDPKGPackage] = [],
                                          policy: InventoryInjectionPolicy,
                                          scanID: String,
                                          revision: UInt64,
                                          updatedAt: Date = .now,
                                          isAuthoritative: Bool = true,
                                          isComplete: Bool = true) async throws {
        for app in applications {
            try await adapter.publish(kind: .inventoryApplication, entityID: app.id,
                revision: revision, value: app, sourceRecordIDs: [scanID], correlationID: scanID, updatedAt: updatedAt)
        }
        for plugin in plugins {
            try await adapter.publish(kind: .inventoryPlugin, entityID: plugin.id,
                revision: revision, value: plugin, sourceRecordIDs: [scanID], correlationID: scanID, updatedAt: updatedAt)
            for component in plugin.components {
                try await adapter.publish(kind: .inventoryComponent, entityID: component.id,
                    revision: revision, value: component, sourceRecordIDs: [plugin.id, scanID],
                    correlationID: scanID, updatedAt: updatedAt)
            }
        }
        for package in dpkgPackages {
            try await adapter.publish(kind: .inventoryPackage, entityID: package.id,
                revision: revision, value: package, sourceRecordIDs: [scanID],
                correlationID: scanID, updatedAt: updatedAt)
        }
        let groups = Dictionary(grouping: plugins, by: \.packageGroupIdentifier)
        for (packageID, members) in groups {
            let projection = E8PackageInventoryProjection(identifier: packageID,
                pluginIdentifiers: members.map(\.identifier).sorted(),
                packageIdentifiers: Array(Set(members.compactMap(\.packageIdentifier))).sorted(),
                managedPackageIdentifiers: Array(Set(members.compactMap(\.managedPackageIdentifier))).sorted())
            try await adapter.publish(kind: .inventoryPackage, entityID: packageID,
                revision: revision, value: projection, sourceRecordIDs: members.map(\.identifier),
                correlationID: scanID, updatedAt: updatedAt)
        }
        try await adapter.publish(kind: .inventoryUserPolicy, entityID: "effective-policy",
            revision: revision, value: policy, sourceRecordIDs: [scanID], correlationID: scanID, updatedAt: updatedAt)
        // This marker is deliberately last: consumers only accept records carrying its scan ID.
        // A partially published newer scan therefore cannot be mistaken for a committed snapshot.
        let relationships = plugins.flatMap { plugin in
            plugin.associatedBundleIdentifiers.map { "native:\(plugin.identifier):\($0.lowercased())" } +
            plugin.extendedAssociatedBundleIdentifiers.map { "extended:\(plugin.identifier):\($0.lowercased())" }
        }.sorted()
        let marker = E8InventorySnapshotCommit(scanID: scanID,
            applicationIdentifiers: applications.map(\.id).sorted(),
            pluginIdentifiers: plugins.map(\.id).sorted(),
            componentIdentifiers: plugins.flatMap { $0.components.map(\.id) }.sorted(),
            packageIdentifiers: Array(Set(dpkgPackages.map(\.id)).union(groups.keys)).sorted(),
            relationshipIdentifiers: relationships, policyEntityID: "effective-policy",
            isAuthoritative: isAuthoritative, isComplete: isComplete, committedAt: updatedAt)
        try await adapter.publish(kind: .inventorySnapshot, entityID: "current",
            revision: revision, value: marker, sourceRecordIDs: [scanID],
            correlationID: scanID, updatedAt: updatedAt)
    }
}

public struct E8InventorySnapshotCommit: Codable, Equatable, Sendable {
    public let scanID: String
    public let applicationIdentifiers: [String]
    public let pluginIdentifiers: [String]
    public let componentIdentifiers: [String]
    public let packageIdentifiers: [String]
    public let relationshipIdentifiers: [String]
    public let policyEntityID: String
    public let isAuthoritative: Bool
    public let isComplete: Bool
    public let committedAt: Date

    public init(scanID: String, applicationIdentifiers: [String], pluginIdentifiers: [String],
                componentIdentifiers: [String], packageIdentifiers: [String],
                relationshipIdentifiers: [String] = [], policyEntityID: String = "effective-policy",
                isAuthoritative: Bool = true, isComplete: Bool = true, committedAt: Date = .now) {
        self.scanID = scanID; self.applicationIdentifiers = applicationIdentifiers
        self.pluginIdentifiers = pluginIdentifiers; self.componentIdentifiers = componentIdentifiers
        self.packageIdentifiers = packageIdentifiers; self.relationshipIdentifiers = relationshipIdentifiers
        self.policyEntityID = policyEntityID; self.isAuthoritative = isAuthoritative
        self.isComplete = isComplete; self.committedAt = committedAt
    }
    private enum CodingKeys: String, CodingKey {
        case scanID, applicationIdentifiers, pluginIdentifiers, componentIdentifiers, packageIdentifiers
        case relationshipIdentifiers, policyEntityID, isAuthoritative, isComplete, committedAt
    }
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        scanID = try values.decode(String.self, forKey: .scanID)
        applicationIdentifiers = try values.decode([String].self, forKey: .applicationIdentifiers)
        pluginIdentifiers = try values.decode([String].self, forKey: .pluginIdentifiers)
        componentIdentifiers = try values.decode([String].self, forKey: .componentIdentifiers)
        packageIdentifiers = try values.decode([String].self, forKey: .packageIdentifiers)
        relationshipIdentifiers = try values.decodeIfPresent([String].self, forKey: .relationshipIdentifiers) ?? []
        policyEntityID = try values.decodeIfPresent(String.self, forKey: .policyEntityID) ?? "effective-policy"
        // Old markers do not prove a complete authoritative scan; force a fresh E8 commit.
        isAuthoritative = try values.decodeIfPresent(Bool.self, forKey: .isAuthoritative) ?? false
        isComplete = try values.decodeIfPresent(Bool.self, forKey: .isComplete) ?? false
        committedAt = try values.decode(Date.self, forKey: .committedAt)
    }
}

public struct E8PackageInventoryProjection: Codable, Equatable, Sendable {
    public let identifier: String
    public let pluginIdentifiers: [String]
    public let packageIdentifiers: [String]
    public let managedPackageIdentifiers: [String]
}

/// E9 publishes only its own repository/catalog facts. A remote catalog entry is never
/// promoted to an installed Plugin or Package inventory record.
public struct E9RepositoryCatalogPublisher: Sendable {
    private let adapter: BusinessDataRepositoryPublisherAdapter
    public init(adapter: BusinessDataRepositoryPublisherAdapter) { self.adapter = adapter }

    public func publish(repositories: [RepositoryRecord], packages: [RepositoryPackageRecord],
                        revision: UInt64, correlationID: String, updatedAt: Date = .now) async throws {
        for repository in repositories {
            try await adapter.publish(kind: .repositoryDefinition, entityID: repository.id.uuidString,
                revision: revision, value: repository, sourceRecordIDs: [repository.id.uuidString],
                correlationID: correlationID, updatedAt: updatedAt)
        }
        for package in packages where package.trust == .authenticated {
            try await adapter.publish(kind: .remoteCatalogPackage, entityID: package.id,
                revision: revision, value: package, sourceRecordIDs: [package.repositoryID.uuidString],
                correlationID: correlationID, updatedAt: updatedAt)
        }
    }

    /// Publish an explicit non-downloadable trust tombstone for a remote Package that has
    /// disappeared from the current verified catalog. Normal catalog publication remains
    /// authenticated-only; consumers can still inspect this tombstone but must reject its trust.
    public func publishRemotePackageTombstone(_ package: RepositoryPackageRecord,
                                              revision: UInt64,
                                              correlationID: String,
                                              updatedAt: Date = .now) async throws {
        guard package.trust != .authenticated else { throw SharedBusinessDataError.invalidContract }
        try await adapter.publish(kind: .remoteCatalogPackage, entityID: package.id,
            revision: revision, value: package, sourceRecordIDs: [package.repositoryID.uuidString],
            correlationID: correlationID, updatedAt: updatedAt)
    }

    /// Persist the E9 detail-time join as a durable, versioned projection. The association
    /// is descriptive only: it cannot mutate E6/E8 ownership or installation state.
    public func publishLocalAssociation(_ association: RepositoryLocalPackageAssociation,
                                        remoteRecordID: String,
                                        revision: UInt64,
                                        sourceRecordIDs: [String],
                                        correlationID: String,
                                        updatedAt: Date = .now) async throws {
        guard !remoteRecordID.isEmpty,
              sourceRecordIDs.contains(where: { !$0.isEmpty }) else {
            throw SharedBusinessDataError.invalidContract
        }
        try await adapter.publish(kind: .localPackageAssociation,
            entityID: remoteRecordID, revision: revision, value: association,
            sourceRecordIDs: sourceRecordIDs, correlationID: correlationID, updatedAt: updatedAt)
    }
}
