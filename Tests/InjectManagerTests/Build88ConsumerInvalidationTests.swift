import XCTest
@testable import InjectManager

final class Build88ConsumerInvalidationTests: XCTestCase {
    private func databaseURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("Build88-\(UUID().uuidString).sqlite")
    }

    func testSixRemainingDomainsPersistTheirOwnInvalidationHandoff() async throws {
        let domains: [BusinessDataDomain] = [.e1InputProcessing, .e2Conversion, .e6InstallationDeployment,
            .e7EnvironmentManagement, .e8Inventory, .e9Repository]
        for domain in domains {
            let url = databaseURL()
            let store = try SQLiteBusinessDataConsumerInvalidationStore(consumer: domain, databaseURL: url)
            let event = SharedBusinessDataInvalidation(id: "event-\(domain.rawValue)", sourceOwner: .e8Inventory,
                sourceKind: .inventoryPlugin, sourceEntityID: "plugin.test", sourceRevision: 42,
                consumer: domain, reason: "inventory revision changed", createdAt: .now, isAcknowledged: false)
            try await store.record(event)
            try await store.record(event) // replay is idempotent
            let integrity = try await store.integrityCheck()
            XCTAssertTrue(integrity)
            let reopened = try SQLiteBusinessDataConsumerInvalidationStore(consumer: domain, databaseURL: url)
            let receipts = try await reopened.pendingReceipts()
            XCTAssertEqual(receipts, [event.id])
        }
    }

    func testConsumerStoreRejectsEventsAddressedToAnotherDomain() async throws {
        let store = try SQLiteBusinessDataConsumerInvalidationStore(consumer: .e6InstallationDeployment, databaseURL: databaseURL())
        let event = SharedBusinessDataInvalidation(id: "wrong-consumer", sourceOwner: .e8Inventory,
            sourceKind: .inventoryPlugin, sourceEntityID: "plugin.test", sourceRevision: 1,
            consumer: .e9Repository, reason: "wrong route", createdAt: .now, isAcknowledged: false)
        do { try await store.record(event); XCTFail("Cross-domain receipt must be rejected") }
        catch { XCTAssertTrue(error is SharedBusinessDataError) }
    }
}
