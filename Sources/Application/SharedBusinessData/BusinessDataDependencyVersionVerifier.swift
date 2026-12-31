import Foundation

/// Immutable dependency view used by a recovery execution. It includes the latest published
/// source record (not an owner-side object) and its integrity-checked revision.
public struct BusinessDataDependencySnapshot: Codable, Equatable, Sendable {
    public let owner: BusinessDataDomain
    public let kind: SharedBusinessRecordKind
    public let entityID: String
    public let revision: UInt64?
    public let payloadSHA256: String?
    public let schemaVersion: Int?
    public let observedAt: Date
    public init(owner: BusinessDataDomain, kind: SharedBusinessRecordKind, entityID: String,
                revision: UInt64?, payloadSHA256: String?, schemaVersion: Int?, observedAt: Date = .now) {
        self.owner = owner; self.kind = kind; self.entityID = entityID; self.revision = revision
        self.payloadSHA256 = payloadSHA256; self.schemaVersion = schemaVersion; self.observedAt = observedAt
    }
}

public struct BusinessDataDependencyVersionVerifier: Sendable {
    private let reader: any SharedBusinessDataReading
    public init(reader: any SharedBusinessDataReading) { self.reader = reader }

    public func snapshot(for event: SharedBusinessDataInvalidation) async throws -> (BusinessDataDependencyVerification, [SharedBusinessDataRecord]) {
        guard event.sourceKind.owner == event.sourceOwner, event.sourceRevision > 0,
              !event.sourceEntityID.isEmpty, !event.id.isEmpty else { throw SharedBusinessDataError.invalidContract }
        let records = try await reader.read(SharedBusinessDataQuery(requester: event.consumer,
            owner: event.sourceOwner, kind: event.sourceKind, entityID: event.sourceEntityID,
            includeHistory: false, limit: 2))
        guard let latest = records.max(by: { $0.revision < $1.revision }) else {
            return (BusinessDataDependencyVerification(event: event, observedRevision: nil, state: .missing), [])
        }
        guard latest.hasValidIntegrity, latest.owner == event.sourceOwner, latest.kind == event.sourceKind,
              latest.entityID == event.sourceEntityID else {
            return (BusinessDataDependencyVerification(event: event, observedRevision: latest.revision, state: .integrityFailure), [])
        }
        let state: BusinessDataDependencyVerification.State = latest.revision == event.sourceRevision ? .current : .superseded
        return (BusinessDataDependencyVerification(event: event, observedRevision: latest.revision, state: state), [latest])
    }

    public func verify(_ event: SharedBusinessDataInvalidation) async throws -> BusinessDataDependencyVerification {
        try await snapshot(for: event).0
    }
}

public extension BusinessDataDependencyVersionVerifier {
    /// Captures a deterministic, sorted set of current published dependencies for a target request.
    /// Missing or ambiguous dependencies fail closed rather than producing a partial snapshot.
    func capture(_ references: [BusinessDataDependencyReference], requester: BusinessDataDomain) async throws -> [BusinessDataDependencyBinding] {
        let unique = Array(Set(references)).sorted {
            ($0.owner.rawValue, $0.kind.rawValue, $0.entityID) < ($1.owner.rawValue, $1.kind.rawValue, $1.entityID)
        }
        guard !unique.isEmpty else { throw SharedBusinessDataError.invalidContract }
        var bindings: [BusinessDataDependencyBinding] = []
        for reference in unique {
            guard reference.kind.owner == reference.owner, !reference.entityID.isEmpty else {
                throw SharedBusinessDataError.invalidContract
            }
            let rows = try await reader.read(.init(requester: requester, owner: reference.owner,
                kind: reference.kind, entityID: reference.entityID, includeHistory: false, limit: 2))
            guard rows.count == 1, let row = rows.first else { throw SharedBusinessDataError.notPublished }
            bindings.append(try BusinessDataDependencyBinding(reference: reference, record: row))
        }
        return bindings
    }

    /// Compare-before-commit guard. Every dependency must still have the exact revision, digest,
    /// schema and record identity captured before expensive analysis/configuration work began.
    func verifyUnchanged(_ bindings: [BusinessDataDependencyBinding], requester: BusinessDataDomain) async throws -> Bool {
        guard !bindings.isEmpty else { return false }
        for binding in bindings {
            let reference = binding.reference
            let rows = try await reader.read(.init(requester: requester, owner: reference.owner,
                kind: reference.kind, entityID: reference.entityID, includeHistory: false, limit: 2))
            guard rows.count == 1, let latest = rows.first, latest.hasValidIntegrity,
                  latest.id == binding.recordID, latest.revision == binding.revision,
                  latest.payloadSHA256 == binding.payloadSHA256,
                  latest.schemaVersion == binding.schemaVersion else { return false }
        }
        return true
    }
}
