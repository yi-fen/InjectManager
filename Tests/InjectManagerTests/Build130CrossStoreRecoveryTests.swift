import XCTest
@testable import InjectManager

final class Build130CrossStoreRecoveryTests: XCTestCase {
    func testE6AndE8ChangesKeepE9InvalidationsDurableAcrossRestartUntilAcknowledged() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build130-Outbox-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let databaseURL = root.appendingPathComponent("shared.sqlite3")

        try await publishSourceChanges(databaseURL: databaseURL)

        // A fresh SQLite actor models a new process after E6/E8 committed but E9 had not run.
        let restarted = try SQLiteSharedBusinessDataStore(databaseURL: databaseURL)
        let pending = try await restarted.pendingInvalidations(for: .e9Repository, limit: 100)
        XCTAssertEqual(Set(pending.map(\.sourceOwner)), Set([.e6InstallationDeployment, .e8Inventory]))
        XCTAssertEqual(pending.count, 2, "E6 identity and E8 inventory are independent E9 inputs")
        XCTAssertTrue(pending.allSatisfy { !$0.isAcknowledged })

        // Simulate a failed E9 recovery: no acknowledgement is written. Another restart must
        // still see the same event identities, not newly manufactured duplicate work.
        let eventIDs = Set(pending.map(\.id))
        let afterFailedAttempt = try SQLiteSharedBusinessDataStore(databaseURL: databaseURL)
        let stillPending = try await afterFailedAttempt.pendingInvalidations(for: .e9Repository, limit: 100)
        XCTAssertEqual(Set(stillPending.map(\.id)), eventIDs)

        // A successful E9 rebuild acknowledges each source event only after its owner-side
        // recovery has completed. The acknowledgement itself is durable across process restart.
        for event in stillPending {
            try await afterFailedAttempt.acknowledgeInvalidation(id: event.id, consumer: .e9Repository)
        }
        let finalStore = try SQLiteSharedBusinessDataStore(databaseURL: databaseURL)
        let drained = try await finalStore.pendingInvalidations(for: .e9Repository, limit: 100)
        XCTAssertTrue(drained.isEmpty)
    }

    func testE9AssociationCheckpointDoesNotAdvanceOnFailureAndSurvivesSuccessfulRestart() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build130-E9-Checkpoint-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: root) }
        let firstProcess = try SQLiteRepositoryCatalogRepository(databaseURL: root)
        let initialCheckpoint = try await firstProcess.lastAssociatedInventoryScanID()
        XCTAssertNil(initialCheckpoint)

        // Failure before all E9 projections commit must leave the old checkpoint untouched.
        // A process restart therefore has a deterministic retry condition.
        let afterFailure = try SQLiteRepositoryCatalogRepository(databaseURL: root)
        let checkpointAfterFailure = try await afterFailure.lastAssociatedInventoryScanID()
        XCTAssertNil(checkpointAfterFailure)

        try await afterFailure.markAssociatedInventoryScanProcessed(scanID: "e8-scan-build130-1")
        let afterSuccessfulRestart = try SQLiteRepositoryCatalogRepository(databaseURL: root)
        let restoredCheckpoint = try await afterSuccessfulRestart.lastAssociatedInventoryScanID()
        XCTAssertEqual(restoredCheckpoint, "e8-scan-build130-1")

        // Repeating the same successful checkpoint is idempotent and does not regress to an
        // older E8 snapshot after a newer one has been processed.
        try await afterSuccessfulRestart.markAssociatedInventoryScanProcessed(scanID: "e8-scan-build130-2", revision: 200)
        // A delayed worker for an older E8 scan must not regress the checkpoint.
        try await afterSuccessfulRestart.markAssociatedInventoryScanProcessed(scanID: "e8-scan-build130-1", revision: 100)
        let finalProcess = try SQLiteRepositoryCatalogRepository(databaseURL: root)
        let finalCheckpoint = try await finalProcess.lastAssociatedInventoryScanID()
        let finalRevision = try await finalProcess.lastAssociatedInventoryRevision()
        XCTAssertEqual(finalCheckpoint, "e8-scan-build130-2")
        XCTAssertEqual(finalRevision, 200)
    }

    private func publishSourceChanges(databaseURL: URL) async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: databaseURL)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let e6 = BusinessDataDomainPublisher(owner: .e6InstallationDeployment, store: store)
        let e8 = BusinessDataDomainPublisher(owner: .e8Inventory, store: store)
        let e6Record = SharedBusinessDataRecord(id: "e6-managed-build130-r1", kind: .managedPackageIdentity,
            entityID: "managed.build130", schemaVersion: 1, revision: 1, createdAt: now, updatedAt: now,
            provenance: .init(producer: .e6InstallationDeployment, producerComponent: "Build130CrossStoreTest"),
            payload: Data("{\"package\":\"managed.build130\"}".utf8))
        let e8Record = SharedBusinessDataRecord(id: "e8-snapshot-build130-r1", kind: .inventorySnapshot,
            entityID: "e8-scan-build130-1", schemaVersion: 1, revision: 1, createdAt: now, updatedAt: now,
            provenance: .init(producer: .e8Inventory, producerComponent: "Build130CrossStoreTest"),
            payload: Data("{\"scanID\":\"e8-scan-build130-1\"}".utf8))
        try await e6.publish(e6Record)
        try await e8.publish(e8Record)
    }
}
