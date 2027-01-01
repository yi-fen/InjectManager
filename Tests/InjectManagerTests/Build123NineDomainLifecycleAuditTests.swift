import XCTest
@testable import InjectManager

final class Build123NineDomainLifecycleAuditTests: XCTestCase {
    func testEveryDomainReaderCanReadEveryPublishedOwnerProjection() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build123-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: root.appendingPathComponent("SharedBusinessData.sqlite"))
        for kind in SharedBusinessRecordKind.allCases {
            let owner = kind.owner
            let now = Date(timeIntervalSince1970: 1_800_000_000)
            let record = SharedBusinessDataRecord(id: "\(kind.rawValue):audit:r1", kind: kind,
                entityID: "audit-\(kind.rawValue)", schemaVersion: 1, revision: 1,
                createdAt: now, updatedAt: now,
                provenance: .init(producer: owner, producerComponent: "Build123Audit"),
                payload: Data("{\"kind\":\"\(kind.rawValue)\"}".utf8))
            try await BusinessDataDomainPublisher(owner: owner, store: store).publish(record)
        }
        let registry = BusinessDataConsumerRegistry(access: SharedBusinessDataAccessService(store: store))
        XCTAssertEqual(registry.coveredConsumers, Set(BusinessDataDomain.allCases))
        for requester in BusinessDataDomain.allCases {
            let reader = try XCTUnwrap(registry.reader(for: requester))
            let records = try await reader.read(SharedBusinessDataQuery(requester: requester, limit: 10_000))
            XCTAssertEqual(Set(records.map(\.kind)), Set(SharedBusinessRecordKind.allCases),
                "\(requester.rawValue) cannot read every published domain projection")
        }
    }

    func testE2ReadsOnlyItsRequiredE1AndE7BusinessDomains() throws {
        let file = E1StagedInputFile(originalName: "sample.deb", relativePath: "sample.deb",
            kind: .deb, byteCount: 1, sha256: String(repeating: "a", count: 64), entryCount: 1)
        let manifest = E1InputBatchManifest(batchIdentifier: "batch-123", installJobIdentifier: "job-123",
            suggestedTargetBundleIdentifier: nil, files: [file])
        let queries = E2ProductionEvidenceProvider.sharedBusinessDataQueries(manifest: manifest)
        XCTAssertEqual(queries.count, 2)
        XCTAssertEqual(queries.first(where: { $0.owner == .e1InputProcessing })?.entityID, "batch-123")
        XCTAssertEqual(queries.first(where: { $0.owner == .e1InputProcessing })?.kind, .inputAnalysis)
        XCTAssertEqual(queries.first(where: { $0.owner == .e7EnvironmentManagement })?.entityID, "current")
        XCTAssertFalse(queries.contains { [.e3PluginAnalysis, .e4ApplicationAnalysis, .e5CompatibilityConfiguration,
            .e6InstallationDeployment, .e8Inventory, .e9Repository].contains($0.owner ?? .e1InputProcessing) })
    }

    func testE9ReadsMoreThanTenThousandE8RowsWithKeysetPagination() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build123-E9-Paging-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: root)
        let publisher = BusinessDataDomainPublisher(owner: .e8Inventory, store: store)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        for index in 0..<10_503 {
            let record = SharedBusinessDataRecord(id: String(format: "inventory.component:%05d", index),
                kind: .inventoryComponent, entityID: "component-\(index)", schemaVersion: 1, revision: 1,
                createdAt: now.addingTimeInterval(Double(index)), updatedAt: now.addingTimeInterval(Double(index)),
                provenance: .init(producer: .e8Inventory, producerComponent: "Build123Paging"),
                payload: Data("{\"id\":\"component-\(index)\"}".utf8))
            try await publisher.publish(record)
        }
        let reader = BusinessDataDomainReader(requester: .e9Repository, access: SharedBusinessDataAccessService(store: store))
        let rows = try await E9ManagedPackageIdentityReader.readAllRecords(using: reader, kind: .inventoryComponent)
        XCTAssertEqual(rows.count, 10_503)
    }

    func testSharedProjectionPublisherCannotWriteAnotherDomainAuthority() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build123-Owner-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: root)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let record = SharedBusinessDataRecord(id: "forged", kind: .environmentProfile,
            entityID: "current", schemaVersion: 1, revision: 1, createdAt: now, updatedAt: now,
            provenance: .init(producer: .e7EnvironmentManagement, producerComponent: "Build123Audit"),
            payload: Data("{}".utf8))
        do {
            try await BusinessDataDomainPublisher(owner: .e2Conversion, store: store).publish(record)
            XCTFail("E2 must not write E7 authoritative environment data")
        } catch let error as SharedBusinessDataError {
            XCTAssertEqual(error, .ownerMismatch)
        }
    }
}
