import XCTest
@testable import InjectManager

final class Build81BusinessDataRepositoryAdapterTests: XCTestCase {
    private struct Payload: Codable, Sendable, Equatable { let value: String }

    private func temporaryURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("Build81-\(UUID().uuidString).sqlite")
    }

    func testRegistryCreatesExactlyNineOwnerBoundRepositoryAdapters() throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let publishers = Dictionary(uniqueKeysWithValues: BusinessDataDomain.allCases.map {
            ($0, BusinessDataDomainPublisher(owner: $0, store: store))
        })
        let registry = BusinessDataRepositoryAdapterRegistry(publishers: publishers)
        XCTAssertEqual(registry.coveredOwners, Set(BusinessDataDomain.allCases))
        for owner in BusinessDataDomain.allCases { XCTAssertEqual(registry.adapter(for: owner)?.owner, owner) }
    }

    func testEachDomainRepositoryAdapterCanPublishItsOwnSharedContract() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let publishers = Dictionary(uniqueKeysWithValues: BusinessDataDomain.allCases.map {
            ($0, BusinessDataDomainPublisher(owner: $0, store: store))
        })
        let registry = BusinessDataRepositoryAdapterRegistry(publishers: publishers)
        for owner in BusinessDataDomain.allCases {
            let adapter = try XCTUnwrap(registry.adapter(for: owner))
            let kind = try XCTUnwrap(BusinessDataContractCatalog.publishedKinds(ownedBy: owner).first)
            try await adapter.publish(kind: kind, entityID: "entity-\(owner.rawValue)", revision: 1,
                value: Payload(value: owner.rawValue), sourceRecordIDs: ["source-\(owner.rawValue)"])
            let records = try await store.read(SharedBusinessDataQuery(requester: .e8Inventory, owner: owner, kind: kind))
            XCTAssertEqual(records.count, 1)
            XCTAssertEqual(records.first?.owner, owner)
            XCTAssertTrue(records.first?.hasValidIntegrity == true)
        }
    }

    func testE9CatalogPublisherPublishesOnlyAuthenticatedRemotePackages() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let adapter = BusinessDataRepositoryPublisherAdapter(owner: .e9Repository,
            publisher: BusinessDataDomainPublisher(owner: .e9Repository, store: store))
        let publisher = E9RepositoryCatalogPublisher(adapter: adapter)
        let repository = RepositoryRecord(name: "Example", baseURL: "https://example.invalid")
        let authenticated = RepositoryPackageRecord(repositoryID: repository.id, repositoryName: repository.name,
            packageIdentifier: "com.example.plugin", name: "Example", version: "1.0", architecture: "iphoneos-arm64",
            section: "Tweaks", maintainer: nil, author: nil, description: nil, filename: "pool/example.deb",
            size: 10, sha256: String(repeating: "a", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "https://example.invalid/pool/example.deb")!, trust: .authenticated)
        let untrusted = RepositoryPackageRecord(repositoryID: repository.id, repositoryName: repository.name,
            packageIdentifier: "com.example.untrusted", name: "Untrusted", version: "1.0", architecture: "iphoneos-arm64",
            section: nil, maintainer: nil, author: nil, description: nil, filename: "pool/untrusted.deb",
            size: 10, sha256: String(repeating: "b", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "https://example.invalid/pool/untrusted.deb")!, trust: .unknown)
        try await publisher.publish(repositories: [repository], packages: [authenticated, untrusted],
            revision: 1, correlationID: "refresh-1")
        let access = SharedBusinessDataAccessService(store: store)
        let e8Consumer = BusinessDataDomainReader(requester: .e8Inventory, access: access)
        let definitions = try await e8Consumer.read(SharedBusinessDataQuery(requester: .e8Inventory, kind: .repositoryDefinition))
        let catalog = try await e8Consumer.read(SharedBusinessDataQuery(requester: .e8Inventory, kind: .remoteCatalogPackage))
        XCTAssertEqual(definitions.count, 1)
        XCTAssertEqual(catalog.count, 1)
        XCTAssertEqual(catalog.first?.entityID, authenticated.id)
    }

    func testConsumerReaderCannotImpersonateAnotherBusinessDomain() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let reader = BusinessDataDomainReader(requester: .e5CompatibilityConfiguration,
            access: SharedBusinessDataAccessService(store: store))
        do {
            _ = try await reader.read(SharedBusinessDataQuery(requester: .e8Inventory, kind: .inventoryPlugin))
            XCTFail("Expected requester identity mismatch")
        } catch let error as SharedBusinessDataError { XCTAssertEqual(error, .invalidQuery) }
    }

    func testRepositoryAdapterRejectsForeignOwnerButPublishesAllOwnedKinds() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let adapter = BusinessDataRepositoryPublisherAdapter(owner: .e8Inventory,
            publisher: BusinessDataDomainPublisher(owner: .e8Inventory, store: store))
        do {
            try await adapter.publish(kind: .pluginAnalysis, entityID: "p", revision: 1, value: Payload(value: "x"))
            XCTFail("Expected owner mismatch")
        } catch let error as SharedBusinessDataError { XCTAssertEqual(error, .ownerMismatch) }
        try await adapter.publish(kind: .inventoryPrivateSettings, entityID: "settings", revision: 1, value: Payload(value: "x"))
    }

    func testE8SnapshotPublisherEmitsApplicationPluginComponentPackageAndPolicyProjections() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let adapter = BusinessDataRepositoryPublisherAdapter(owner: .e8Inventory,
            publisher: BusinessDataDomainPublisher(owner: .e8Inventory, store: store))
        let publisher = E8InventoryRepositoryPublisher(adapter: adapter)
        let app = InventoryApplication(bundleIdentifier: "com.example.app", displayName: "Example",
            bundlePath: "/Applications/Example.app", isSystemApplication: false, isVerified: true)
        let component = InventoryComponent(name: "Example.dylib", kind: "dylib", path: "/Library/Inject/Example.dylib")
        let plugin = InventoryPlugin(identifier: "com.example.plugin", displayName: "Example Plugin",
            packageIdentifier: "com.example", ownership: .packageManager, packageKind: .dpkgPackage,
            components: [component], isVerified: true)
        let policy = InventoryInjectionPolicy()
        try await publisher.publishCommittedSnapshot(applications: [app], plugins: [plugin], policy: policy,
            scanID: "scan-1", revision: 1)
        let access = SharedBusinessDataAccessService(store: store)
        let consumer = BusinessDataDomainReader(requester: .e5CompatibilityConfiguration, access: access)
        for kind: SharedBusinessRecordKind in [.inventoryApplication, .inventoryPlugin, .inventoryComponent, .inventoryPackage, .inventoryUserPolicy] {
            let records = try await consumer.read(SharedBusinessDataQuery(requester: .e5CompatibilityConfiguration, owner: .e8Inventory, kind: kind))
            XCTAssertEqual(records.count, 1, "Missing projection \(kind.rawValue)")
        }
    }
}
