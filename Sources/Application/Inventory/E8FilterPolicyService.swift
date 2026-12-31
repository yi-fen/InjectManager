import Foundation

/// E8 owns the persisted Filter baseline and deployment reconciliation state.
/// E5 requests mutations through this owner-side use case and reads projections only
/// through its BusinessDataDomainReader.
public struct E8FilterPolicyStateProjection: Codable, Equatable, Sendable {
    public let pendingPluginIdentifiers: [String]
    public let updatedAt: Date
    public init(pendingPluginIdentifiers: [String], updatedAt: Date = .now) {
        self.pendingPluginIdentifiers = Array(Set(pendingPluginIdentifiers.map { $0.lowercased() })).sorted()
        self.updatedAt = updatedAt
    }
}

public struct E8FilterPolicyService: Sendable {
    private let persistence: any FilterPolicyPersistence
    private let publisher: BusinessDataRepositoryPublisherAdapter

    public init(persistence: any FilterPolicyPersistence, publisher: BusinessDataRepositoryPublisherAdapter) {
        self.persistence = persistence
        self.publisher = publisher
    }

    @discardableResult
    public func saveBaselineIfAbsent(_ baseline: FilterPolicyBaseline) async throws -> FilterPolicyBaseline {
        let stored = try await persistence.saveFilterPolicyBaselineIfAbsent(baseline)
        let revision = UInt64(max(1, stored.createdAt.timeIntervalSince1970 * 1_000_000))
        try await publisher.publish(kind: .inventoryFilterPolicyBaseline, entityID: stored.canonicalPath,
            revision: revision, value: stored, sourceRecordIDs: [stored.canonicalPath],
            correlationID: "e8-filter-baseline-\(revision)", updatedAt: stored.createdAt)
        return stored
    }

    public func markPending(pluginIdentifiers: [String], generation: String) async throws {
        try await persistence.markFilterPolicyPending(pluginIdentifiers: pluginIdentifiers, generation: generation)
        try await publishCurrentState()
    }

    public func markApplied(pluginIdentifiers: [String], generation: String, receipt: Data) async throws {
        try await persistence.markFilterPolicyApplied(pluginIdentifiers: pluginIdentifiers, generation: generation, receipt: receipt)
        try await publishCurrentState()
    }

    public func recordFailure(pluginIdentifiers: [String], generation: String, message: String) async throws {
        try await persistence.recordFilterPolicyFailure(pluginIdentifiers: pluginIdentifiers, generation: generation, message: message)
        try await publishCurrentState()
    }

    public func publishCurrentState() async throws {
        let pending = try await persistence.pendingFilterPolicyPluginIdentifiers()
        let projection = E8FilterPolicyStateProjection(pendingPluginIdentifiers: pending)
        let revision = UInt64(max(1, projection.updatedAt.timeIntervalSince1970 * 1_000_000))
        try await publisher.publish(kind: .inventoryFilterPolicyState, entityID: "current",
            revision: revision, value: projection, sourceRecordIDs: projection.pendingPluginIdentifiers,
            correlationID: "e8-filter-policy-state-\(revision)", updatedAt: projection.updatedAt)
    }
}
