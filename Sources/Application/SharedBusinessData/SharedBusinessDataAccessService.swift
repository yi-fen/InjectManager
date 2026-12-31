import Foundation

/// Application-owned cross-domain read boundary. Consumers receive published snapshots only;
/// writes remain routed to the owning domain's own use cases and repositories.
public struct SharedBusinessDataAccessService: SharedBusinessDataReading, Sendable {
    private let store: any SharedBusinessDataReading
    public init(store: any SharedBusinessDataReading) { self.store = store }

    public func read(_ query: SharedBusinessDataQuery) async throws -> [SharedBusinessDataRecord] {
        guard query.limit > 0,
              query.kind == nil || query.owner == nil || query.kind?.owner == query.owner else {
            throw SharedBusinessDataError.invalidQuery
        }
        let records = try await store.read(query)
        return try records.compactMap { record in
            guard let contract = BusinessDataContractCatalog.descriptor(for: record.kind),
                  contract.owner == record.owner,
                  record.provenance.producer == record.owner,
                  record.schemaVersion == contract.schemaVersion else {
                throw SharedBusinessDataError.invalidContract
            }
            guard record.hasValidIntegrity else { throw SharedBusinessDataError.integrityFailure }
            if let owner = query.owner, owner != record.owner { throw SharedBusinessDataError.invalidQuery }
            if let kind = query.kind, kind != record.kind { throw SharedBusinessDataError.invalidQuery }
            if let entityID = query.entityID, entityID != record.entityID { throw SharedBusinessDataError.invalidQuery }
            if let minimumRevision = query.minimumRevision, record.revision < minimumRevision { throw SharedBusinessDataError.invalidQuery }
            return record
        }
    }
}

/// Owner-bound publisher prevents a caller from selecting another domain at each write.
public struct BusinessDataDomainPublisher: Sendable {
    public let owner: BusinessDataDomain
    private let store: any SharedBusinessDataStore
    public init(owner: BusinessDataDomain, store: any SharedBusinessDataStore) {
        self.owner = owner; self.store = store
    }
    public func publish(_ record: SharedBusinessDataRecord) async throws {
        guard record.owner == owner, record.kind.owner == owner,
              record.provenance.producer == owner,
              let contract = BusinessDataContractCatalog.descriptor(for: record.kind),
              contract.schemaVersion == record.schemaVersion else {
            throw SharedBusinessDataError.ownerMismatch
        }
        guard record.hasValidIntegrity else { throw SharedBusinessDataError.integrityFailure }
        try await store.publish(record, as: owner)
    }
}

/// Consumer-facing read adapter. Requester identity is fixed for audit provenance; it never
/// narrows visibility. Every domain can read every published business projection.
public struct BusinessDataDomainReader: SharedBusinessDataReading, Sendable {
    public let requester: BusinessDataDomain
    private let access: SharedBusinessDataAccessService

    public init(requester: BusinessDataDomain, access: SharedBusinessDataAccessService) {
        self.requester = requester
        self.access = access
    }

    public func read(_ query: SharedBusinessDataQuery) async throws -> [SharedBusinessDataRecord] {
        guard query.requester == requester else { throw SharedBusinessDataError.invalidQuery }
        return try await access.read(query)
    }
}

/// One read-only consumer port for each E1-E9 business domain.
public struct BusinessDataConsumerRegistry: Sendable {
    private let readers: [BusinessDataDomain: BusinessDataDomainReader]

    public init(access: SharedBusinessDataAccessService) {
        readers = Dictionary(uniqueKeysWithValues: BusinessDataDomain.allCases.map {
            ($0, BusinessDataDomainReader(requester: $0, access: access))
        })
    }

    public func reader(for domain: BusinessDataDomain) -> BusinessDataDomainReader? {
        readers[domain]
    }

    public var coveredConsumers: Set<BusinessDataDomain> { Set(readers.keys) }
}
