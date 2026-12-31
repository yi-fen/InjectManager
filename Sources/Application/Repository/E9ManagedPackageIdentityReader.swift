import Foundation

/// E9 reads E6's published Managed Package identity; it never opens E6's SQLite Repository.
public struct E9ManagedPackageIdentityReader: Sendable {
    private let reader: BusinessDataDomainReader

    public init(reader: BusinessDataDomainReader) { self.reader = reader }

    /// Reads E8's complete committed inventory snapshot through the universal shared-data
    /// service. E9 never receives E8 repositories or reads E8's SQLite database directly.
    public func readInventorySnapshot() async throws -> E9InventorySnapshot {
        // Complete keyset pagination is required: a fixed 10,000-row query can silently
        // turn a large but healthy E8 inventory into an incomplete E9 association view.
        func records(_ kind: SharedBusinessRecordKind, entityID: String? = nil) async throws -> [SharedBusinessDataRecord] {
            try await Self.readAllRecords(using: reader, kind: kind, entityID: entityID)
        }
        guard let markerRow = try await records(.inventorySnapshot, entityID: "current").max(by: {
            ($0.revision, $0.updatedAt, $0.id) < ($1.revision, $1.updatedAt, $1.id)
        }),
              let marker = try? JSONDecoder.businessDataDecoder.decode(E8InventorySnapshotCommit.self, from: markerRow.payload),
              marker.scanID == markerRow.provenance.correlationID else {
            throw SharedBusinessDataError.invalidContract
        }
        let pluginRows = try await records(.inventoryPlugin).filter { $0.provenance.correlationID == marker.scanID }
        let packageRows = try await records(.inventoryPackage).filter { $0.provenance.correlationID == marker.scanID }
        let componentRows = try await records(.inventoryComponent).filter { $0.provenance.correlationID == marker.scanID }
        let plugins = try pluginRows.map { try JSONDecoder.businessDataDecoder.decode(InventoryPlugin.self, from: $0.payload) }
        let dpkgPackages = packageRows.compactMap { try? JSONDecoder.businessDataDecoder.decode(InventoryDPKGPackage.self, from: $0.payload) }
        let componentIDs = plugins.flatMap { $0.components.map(\.id) }
        guard Set(pluginRows.map(\.entityID)) == Set(marker.pluginIdentifiers),
              Set(componentRows.map(\.entityID)) == Set(marker.componentIdentifiers),
              Set(componentIDs) == Set(marker.componentIdentifiers),
              Set(packageRows.map(\.entityID)) == Set(marker.packageIdentifiers),
              Set(dpkgPackages.map(\.id)).isSubset(of: Set(marker.packageIdentifiers)) else {
            throw SharedBusinessDataError.invalidContract
        }
        return E9InventorySnapshot(plugins: plugins, dpkgPackages: dpkgPackages,
            isAuthoritative: marker.isAuthoritative, isComplete: marker.isComplete,
            scanID: marker.scanID, revision: markerRow.revision)
    }

    static func readAllRecords(using reader: BusinessDataDomainReader,
                               kind: SharedBusinessRecordKind,
                               entityID: String? = nil) async throws -> [SharedBusinessDataRecord] {
        var result: [SharedBusinessDataRecord] = []
        var cursor: SharedBusinessDataRecord?
        while true {
            let query = SharedBusinessDataQuery(requester: .e9Repository,
                owner: .e8Inventory, kind: kind, entityID: entityID, includeHistory: true,
                limit: 500, afterUpdatedAt: cursor?.updatedAt, afterRecordID: cursor?.id)
            let page = try await reader.read(query)
            result.append(contentsOf: page)
            guard page.count == 500, let last = page.last else { break }
            cursor = last
        }
        return result
    }

    public func readManagedPackages(for plugins: [InventoryPlugin]) async throws -> [ManagedPackageRecord] {
        let identifiers = Array(Set(plugins.compactMap(\.managedPackageIdentifier))).sorted()
        var records: [ManagedPackageRecord] = []
        for identifier in identifiers {
            let query = SharedBusinessDataQuery(requester: .e9Repository,
                owner: .e6InstallationDeployment, kind: .managedPackageIdentity,
                entityID: identifier, limit: 1)
            guard let shared = try await reader.read(query).first else {
                throw SharedBusinessDataError.invalidContract
            }
            let record = try JSONDecoder.businessDataDecoder.decode(ManagedPackageRecord.self, from: shared.payload)
            guard record.managedPackageIdentifier == identifier,
                  record.state == .installed || record.state == .modified else {
                throw SharedBusinessDataError.invalidContract
            }
            records.append(record)
        }
        return records
    }
}

/// Immutable E8 inventory facts consumed by E9 through SharedBusinessData.
public struct E9InventorySnapshot: Sendable {
    public let plugins: [InventoryPlugin]
    public let dpkgPackages: [InventoryDPKGPackage]
    public let isAuthoritative: Bool
    public let isComplete: Bool
    public let scanID: String
    public let revision: UInt64
}
