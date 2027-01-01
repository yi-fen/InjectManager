import XCTest
@testable import InjectManager

final class Build90RecoveryExecutionTests: XCTestCase {
    private func url() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("Build90-\(UUID().uuidString).sqlite") }

    func testMissingRecoveryHandlerIsBlockedAndNeverAcknowledged() async throws {
        let shared = try SQLiteSharedBusinessDataStore(databaseURL: url())
        let source = SharedBusinessDataRecord(id: "inventory.plugin:p:r1", kind: .inventoryPlugin, entityID: "p",
            schemaVersion: 1, revision: 1, createdAt: .now, updatedAt: .now,
            provenance: .init(producer: .e8Inventory, producerComponent: "test"), payload: Data("p".utf8))
        try await BusinessDataDomainPublisher(owner: .e8Inventory, store: shared).publish(source)
        let pending = try await shared.pendingInvalidations(for: .e3PluginAnalysis)
        XCTAssertFalse(pending.isEmpty)
        let e3 = try SQLiteE3PluginAnalysisRepository(databaseURL: url())
        let e4 = try SQLiteE4ApplicationAnalysisRepository(databaseURL: url())
        let e5 = try SQLiteGeneratedPlistRegistryRepository(databaseURL: url())
        let executor = BusinessDataRecoveryRegistry(handlers: [:])
        let coordinator = BusinessDataInvalidationCoordinator(lifecycle: shared, e3: e3, e4: e4, e5: e5,
            versionVerifier: BusinessDataDependencyVersionVerifier(reader: shared), recoveryExecutor: executor)
        let completed = try await coordinator.processPending()
        XCTAssertEqual(completed, 0)
        let stillPending = try await shared.pendingInvalidations(for: .e3PluginAnalysis)
        XCTAssertEqual(stillPending.count, pending.count)
    }

    func testConsumerRecoveryOutcomeIsDurableAndUpdatable() async throws {
        let store = try SQLiteBusinessDataConsumerInvalidationStore(consumer: .e6InstallationDeployment, databaseURL: url())
        let event = SharedBusinessDataInvalidation(id: "build90-event", sourceOwner: .e8Inventory,
            sourceKind: .inventoryPlugin, sourceEntityID: "plugin.one", sourceRevision: 3,
            consumer: .e6InstallationDeployment, reason: "changed", createdAt: .now, isAcknowledged: false)
        let verification = BusinessDataDependencyVerification(event: event, observedRevision: 4, state: .superseded)
        try await store.record(event, verification: verification)
        try await store.recordRecoveryOutcome(eventID: event.id, outcome: .blocked)
        let blocked = try await store.recoveryOutcome(eventID: event.id)
        XCTAssertEqual(blocked, "blocked")
        try await store.recordRecoveryOutcome(eventID: event.id, outcome: .completed)
        let completed = try await store.recoveryOutcome(eventID: event.id)
        XCTAssertEqual(completed, "completed")
        let integrity = try await store.integrityCheck()
        XCTAssertTrue(integrity)
    }
}
