import XCTest
@testable import InjectManager

final class Build86SharedBusinessLifecycleTests: XCTestCase {
    private struct Payload: Codable, Sendable { let value: String }
    private func url() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("Build86-\(UUID().uuidString).sqlite") }

    func testOwnerCommitAtomicallyQueuesDependentInvalidationsAndPersistsAcrossReopen() async throws {
        let database = url()
        do {
            let store = try SQLiteSharedBusinessDataStore(databaseURL: database)
            let publisher = BusinessDataDomainPublisher(owner: .e8Inventory, store: store)
            let record = SharedBusinessDataRecord(id: "inventory.plugin:p:r1", kind: .inventoryPlugin,
                entityID: "plugin.p", schemaVersion: 1, revision: 1, createdAt: .now, updatedAt: .now,
                provenance: .init(producer: .e8Inventory, producerComponent: "test"),
                payload: try JSONEncoder.businessDataEncoder.encode(Payload(value: "v1")))
            try await publisher.publish(record)
            let e3 = try await store.pendingInvalidations(for: .e3PluginAnalysis)
            let e4 = try await store.pendingInvalidations(for: .e4ApplicationAnalysis)
            let e5 = try await store.pendingInvalidations(for: .e5CompatibilityConfiguration)
            XCTAssertEqual(e3.count, 1); XCTAssertEqual(e4.count, 1); XCTAssertEqual(e5.count, 1)
            XCTAssertEqual(e3.first?.sourceRevision, 1)
        }
        let reopened = try SQLiteSharedBusinessDataStore(databaseURL: database)
        let pending = try await reopened.pendingInvalidations(for: .e3PluginAnalysis)
        XCTAssertEqual(pending.count, 1, "Unacknowledged invalidation must survive process restart")
        try await reopened.acknowledgeInvalidation(id: try XCTUnwrap(pending.first?.id), consumer: .e3PluginAnalysis)
        let afterAck = try await reopened.pendingInvalidations(for: .e3PluginAnalysis)
        let integrity = try await reopened.lifecycleIntegrityCheck()
        XCTAssertTrue(afterAck.isEmpty)
        XCTAssertTrue(integrity)
    }

    func testNonDependentAndOwnerPrivateRecordsDoNotCreateInvalidations() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: url())
        let record = SharedBusinessDataRecord(id: "catalog:r1", kind: .remoteCatalogPackage,
            entityID: "catalog.item", schemaVersion: 1, revision: 1, createdAt: .now, updatedAt: .now,
            provenance: .init(producer: .e9Repository, producerComponent: "test"),
            payload: Data("{}".utf8))
        try await BusinessDataDomainPublisher(owner: .e9Repository, store: store).publish(record)
        let e3 = try await store.pendingInvalidations(for: .e3PluginAnalysis)
        XCTAssertTrue(e3.isEmpty)
    }
}
