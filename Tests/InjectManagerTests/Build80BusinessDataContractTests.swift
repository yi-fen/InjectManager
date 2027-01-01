import XCTest
import Foundation
@testable import InjectManager

final class Build80BusinessDataContractTests: XCTestCase {
    func testCatalogCoversAllNineDomainsAndEveryKindHasOneOwner() {
        XCTAssertEqual(Set(BusinessDataDomain.allCases.map(\.rawValue)), Set(["E1","E2","E3","E4","E5","E6","E7","E8","E9"]))
        XCTAssertFalse(BusinessDataContractCatalog.descriptors.isEmpty)
        for domain in BusinessDataDomain.allCases {
            XCTAssertFalse(BusinessDataContractCatalog.publishedKinds(ownedBy: domain).isEmpty, "Missing published contract for \(domain)")
        }
        XCTAssertEqual(Set(BusinessDataContractCatalog.descriptors.map(\.kind)).count, BusinessDataContractCatalog.descriptors.count)
        XCTAssertTrue(BusinessDataContractCatalog.descriptors.allSatisfy { $0.owner == $0.kind.owner })
    }

    func testPublisherRejectsCrossDomainOwnershipForgery() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: tempURL())
        let publisher = BusinessDataDomainPublisher(owner: .e3PluginAnalysis, store: store)
        let record = makeRecord(kind: .pluginAnalysis, producer: .e4ApplicationAnalysis)
        do { try await publisher.publish(record); XCTFail("Expected owner mismatch") }
        catch let error as SharedBusinessDataError { XCTAssertEqual(error, .ownerMismatch) }
    }

    func testSQLiteStorePublishesAndReadsVersionedSharedProjection() async throws {
        let url = try tempURL(); defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: url)
        let publisher = BusinessDataDomainPublisher(owner: .e3PluginAnalysis, store: store)
        let record = makeRecord(kind: .pluginAnalysis, producer: .e3PluginAnalysis)
        try await publisher.publish(record)
        let access = SharedBusinessDataAccessService(store: store)
        let result = try await access.read(.init(requester: .e5CompatibilityConfiguration, owner: .e3PluginAnalysis, kind: .pluginAnalysis, entityID: "com.example.plugin"))
        XCTAssertEqual(result, [record])
        XCTAssertTrue(result[0].hasValidIntegrity)
    }

    func testEveryPublishedBusinessProjectionIsReadableAcrossDomains() async throws {
        let url = try tempURL(); defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: url)
        let record = makeRecord(kind: .inventoryPrivateSettings, producer: .e8Inventory)
        try await store.publish(record, as: .e8Inventory)
        let query = SharedBusinessDataQuery(requester: .e5CompatibilityConfiguration, kind: .inventoryPrivateSettings)
        let directStoreRows = try await store.read(query)
        XCTAssertEqual(directStoreRows, [record], "All published business projections are universally readable")
        let access = SharedBusinessDataAccessService(store: store)
        let rows = try await access.read(query)
        XCTAssertEqual(rows, [record], "E5 must read E8 published settings just like every other projection")
    }

    func testAllNineDomainsReadEveryPublishedBusinessProjection() async throws {
        let url = try tempURL(); defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: url)
        let record = makeRecord(kind: .inventoryPrivateSettings, producer: .e8Inventory)
        try await store.publish(record, as: .e8Inventory)
        let access = SharedBusinessDataAccessService(store: store)
        for requester in BusinessDataDomain.allCases {
            let rows = try await access.read(.init(requester: requester, kind: .inventoryPrivateSettings))
            XCTAssertEqual(rows, [record], "Universal read failed for \(requester.rawValue)")
        }
    }

    func testSharedBusinessDataKeysetCursorReadsAllPagesWithoutOffset() async throws {
        let url = try tempURL(); defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: url)
        for index in 1...3 {
            let record = SharedBusinessDataRecord(id: "record-\(index)", kind: .pluginAnalysis,
                entityID: "plugin-\(index)", schemaVersion: 1, revision: 1,
                createdAt: Date(timeIntervalSince1970: 1_700_000_000),
                updatedAt: Date(timeIntervalSince1970: 1_700_000_000),
                provenance: .init(producer: .e3PluginAnalysis, producerComponent: "cursor-test"),
                payload: Data("payload-\(index)".utf8))
            try await store.publish(record, as: .e3PluginAnalysis)
        }
        let first = try await store.read(.init(requester: .e1InputProcessing, kind: .pluginAnalysis, limit: 2))
        XCTAssertEqual(first.map(\.id), ["record-1", "record-2"])
        let last = try XCTUnwrap(first.last)
        let second = try await store.read(.init(requester: .e1InputProcessing, kind: .pluginAnalysis, limit: 2,
            afterUpdatedAt: last.updatedAt, afterRecordID: last.id))
        XCTAssertEqual(second.map(\.id), ["record-3"])
    }

    func testStaleRevisionCannotReplaceNewerPublishedRevision() async throws {
        let url = try tempURL(); defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: url)
        let newer = makeRecord(kind: .pluginAnalysis, producer: .e3PluginAnalysis, revision: 2, payload: Data("new".utf8))
        let older = makeRecord(kind: .pluginAnalysis, producer: .e3PluginAnalysis, revision: 1, payload: Data("old".utf8))
        try await store.publish(newer, as: .e3PluginAnalysis)
        do { try await store.publish(older, as: .e3PluginAnalysis); XCTFail("Stale revision accepted") }
        catch is SharedBusinessDataPersistenceError { }
        let rows = try await store.read(.init(requester: .e5CompatibilityConfiguration, kind: .pluginAnalysis))
        XCTAssertEqual(rows.map(\.revision), [2])
    }

    func testCompositionRootExposesOnePublisherPerBusinessDomain() throws {
        let root = try temp()
        defer { try? FileManager.default.removeItem(at: root) }
        let composition = try ApplicationCompositionRoot(databaseURL: root.appendingPathComponent("inject.sqlite"))
        XCTAssertEqual(Set(composition.businessDataPublishers.keys), Set(BusinessDataDomain.allCases))
    }

    private func makeRecord(kind: SharedBusinessRecordKind, producer: BusinessDataDomain, revision: UInt64 = 1, payload: Data = Data("projection".utf8)) -> SharedBusinessDataRecord {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        return .init(id: "\(kind.rawValue)-\(revision)", kind: kind, entityID: "com.example.plugin", schemaVersion: 1,
            revision: revision, createdAt: now, updatedAt: now,
            provenance: .init(producer: producer, producerComponent: "Build80Tests"), payload: payload)
    }
    private func tempURL() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory.appendingPathComponent("shared.sqlite")
    }
    private func temp() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }
}
