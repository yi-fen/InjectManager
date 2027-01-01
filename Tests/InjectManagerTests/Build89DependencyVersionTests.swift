import XCTest
@testable import InjectManager

final class Build89DependencyVersionTests: XCTestCase {
    private func url() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("Build89-\(UUID().uuidString).sqlite") }

    func testVerifierCapturesCurrentAndSupersedingOwnerRevision() async throws {
        let shared = try SQLiteSharedBusinessDataStore(databaseURL: url())
        let publisher = BusinessDataDomainPublisher(owner: .e8Inventory, store: shared)
        let first = SharedBusinessDataRecord(id: "inventory.plugin:p:r1", kind: .inventoryPlugin, entityID: "p",
            schemaVersion: 1, revision: 1, createdAt: .now, updatedAt: .now,
            provenance: .init(producer: .e8Inventory, producerComponent: "test"), payload: Data("one".utf8))
        try await publisher.publish(first)
        let event = SharedBusinessDataInvalidation(id: "event-r1", sourceOwner: .e8Inventory, sourceKind: .inventoryPlugin,
            sourceEntityID: "p", sourceRevision: 1, consumer: .e6InstallationDeployment,
            reason: "inventory changed", createdAt: .now, isAcknowledged: false)
        let verifier = BusinessDataDependencyVersionVerifier(reader: shared)
        let current = try await verifier.verify(event)
        XCTAssertEqual(current.state, .current)
        XCTAssertEqual(current.observedRevision, 1)

        let second = SharedBusinessDataRecord(id: "inventory.plugin:p:r2", kind: .inventoryPlugin, entityID: "p",
            schemaVersion: 1, revision: 2, createdAt: .now, updatedAt: .now,
            provenance: .init(producer: .e8Inventory, producerComponent: "test"), payload: Data("two".utf8))
        try await publisher.publish(second)
        let superseded = try await verifier.verify(event)
        XCTAssertEqual(superseded.state, .superseded)
        XCTAssertEqual(superseded.observedRevision, 2)
    }

    func testConsumerPersistsDependencyVerificationAlongsideReceipt() async throws {
        let store = try SQLiteBusinessDataConsumerInvalidationStore(consumer: .e6InstallationDeployment, databaseURL: url())
        let event = SharedBusinessDataInvalidation(id: "event-verified", sourceOwner: .e8Inventory, sourceKind: .inventoryPlugin,
            sourceEntityID: "p", sourceRevision: 4, consumer: .e6InstallationDeployment,
            reason: "changed", createdAt: .now, isAcknowledged: false)
        let verification = BusinessDataDependencyVerification(event: event, observedRevision: 5, state: .superseded)
        try await store.record(event, verification: verification)
        let state = try await store.dependencyVerificationState(eventID: event.id)
        let integrity = try await store.integrityCheck()
        XCTAssertEqual(state, "superseded")
        XCTAssertTrue(integrity)
    }
}
