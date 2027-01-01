import XCTest
@testable import InjectManager

final class Build82BusinessDataIntegrationTests: XCTestCase {
    private func temporaryURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("Build82-\(UUID().uuidString).sqlite")
    }

    func testE5ConsumerReadsAndDecodesCommittedE8InventoryProjection() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let adapter = BusinessDataRepositoryPublisherAdapter(owner: .e8Inventory,
            publisher: BusinessDataDomainPublisher(owner: .e8Inventory, store: store))
        let publisher = E8InventoryRepositoryPublisher(adapter: adapter)
        let app = InventoryApplication(bundleIdentifier: "com.example.reader", displayName: "Reader",
            bundlePath: "/Applications/Reader.app", isSystemApplication: false, isVerified: true)
        let plugin = InventoryPlugin(identifier: "com.example.plugin", displayName: "Plugin",
            packageIdentifier: "com.example.package", ownership: .packageManager,
            packageKind: .dpkgPackage, components: [], associatedBundleIdentifiers: ["com.example.reader"], isVerified: true)
        try await publisher.publishCommittedSnapshot(applications: [app], plugins: [plugin],
            policy: InventoryInjectionPolicy(), scanID: "scan-build82", revision: 1)

        let access = SharedBusinessDataAccessService(store: store)
        let e5Reader = BusinessDataDomainReader(requester: .e5CompatibilityConfiguration, access: access)
        let appRecords = try await e5Reader.read(SharedBusinessDataQuery(requester: .e5CompatibilityConfiguration,
            owner: .e8Inventory, kind: .inventoryApplication))
        let pluginRecords = try await e5Reader.read(SharedBusinessDataQuery(requester: .e5CompatibilityConfiguration,
            owner: .e8Inventory, kind: .inventoryPlugin))
        let policyRecords = try await e5Reader.read(SharedBusinessDataQuery(requester: .e5CompatibilityConfiguration,
            owner: .e8Inventory, kind: .inventoryUserPolicy))
        let markerRecords = try await e5Reader.read(SharedBusinessDataQuery(requester: .e5CompatibilityConfiguration,
            owner: .e8Inventory, kind: .inventorySnapshot))
        let marker = try JSONDecoder.businessDataDecoder.decode(E8InventorySnapshotCommit.self,
            from: XCTUnwrap(markerRecords.first).payload)
        XCTAssertEqual(marker.scanID, "scan-build82")
        XCTAssertEqual(marker.applicationIdentifiers, [app.id])
        XCTAssertEqual(marker.pluginIdentifiers, [plugin.id])
        XCTAssertEqual(marker.componentIdentifiers, [])
        XCTAssertEqual(marker.relationshipIdentifiers, ["native:com.example.plugin:com.example.reader"])
        XCTAssertTrue(marker.isAuthoritative)
        XCTAssertTrue(marker.isComplete)
        XCTAssertEqual(marker.policyEntityID, "effective-policy")

        XCTAssertEqual(try JSONDecoder.businessDataDecoder.decode(InventoryApplication.self, from: XCTUnwrap(appRecords.first).payload), app)
        XCTAssertEqual(try JSONDecoder.businessDataDecoder.decode(InventoryPlugin.self, from: XCTUnwrap(pluginRecords.first).payload), plugin)
        XCTAssertEqual(try JSONDecoder.businessDataDecoder.decode(InventoryInjectionPolicy.self, from: XCTUnwrap(policyRecords.first).payload), InventoryInjectionPolicy())
    }

    func testE9LocalPackageAssociationIsPublishedAsDurableProjection() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let e9Adapter = BusinessDataRepositoryPublisherAdapter(owner: .e9Repository,
            publisher: BusinessDataDomainPublisher(owner: .e9Repository, store: store))
        let e9Reader = BusinessDataDomainReader(requester: .e9Repository,
            access: SharedBusinessDataAccessService(store: store))
        let publisher = E9RepositoryCatalogPublisher(adapter: e9Adapter)
        let e8Adapter = BusinessDataRepositoryPublisherAdapter(owner: .e8Inventory,
            publisher: BusinessDataDomainPublisher(owner: .e8Inventory, store: store))
        try await E8InventoryRepositoryPublisher(adapter: e8Adapter).publishCommittedSnapshot(
            applications: [], plugins: [], dpkgPackages: [], policy: InventoryInjectionPolicy(),
            scanID: "e8-e9-association-test", revision: 1)
        let remote = RepositoryPackageRecord(repositoryID: UUID(), repositoryName: "Test",
            packageIdentifier: "com.example.remote", name: "Remote", version: "2.0", architecture: "iphoneos-arm64",
            section: "Tweaks", maintainer: nil, author: nil, description: nil, filename: "pool/test.deb",
            size: 10, sha256: String(repeating: "a", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "https://example.invalid/test.deb")!, trust: .authenticated)
        let association = try await RepositoryLocalPackageStateService().associationAndPublish(for: remote,
            managedPackageReader: E9ManagedPackageIdentityReader(reader: e9Reader), publisher: publisher,
            revision: 1, correlationID: "e9-association-test")
        XCTAssertEqual(association.status, .notInstalled)
        let rows = try await store.read(SharedBusinessDataQuery(requester: .e5CompatibilityConfiguration,
            owner: .e9Repository, kind: .localPackageAssociation, entityID: remote.id))
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(try JSONDecoder.businessDataDecoder.decode(RepositoryLocalPackageAssociation.self,
            from: XCTUnwrap(rows.first).payload), association)
    }

    func testE9RefusesIncompleteE8SnapshotInsteadOfCalculatingAnAssociation() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let e8Adapter = BusinessDataRepositoryPublisherAdapter(owner: .e8Inventory,
            publisher: BusinessDataDomainPublisher(owner: .e8Inventory, store: store))
        try await E8InventoryRepositoryPublisher(adapter: e8Adapter).publishCommittedSnapshot(
            applications: [], plugins: [], dpkgPackages: [], policy: InventoryInjectionPolicy(),
            scanID: "e8-incomplete-e9-test", revision: 1, isAuthoritative: true, isComplete: false)
        let e9Adapter = BusinessDataRepositoryPublisherAdapter(owner: .e9Repository,
            publisher: BusinessDataDomainPublisher(owner: .e9Repository, store: store))
        let e9Reader = BusinessDataDomainReader(requester: .e9Repository,
            access: SharedBusinessDataAccessService(store: store))
        let remote = RepositoryPackageRecord(repositoryID: UUID(), repositoryName: "Test",
            packageIdentifier: "com.example.remote", name: "Remote", version: "2.0", architecture: "iphoneos-arm64",
            section: "Tweaks", maintainer: nil, author: nil, description: nil, filename: "pool/test.deb",
            size: 10, sha256: String(repeating: "a", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "https://example.invalid/test.deb")!, trust: .authenticated)
        do {
            _ = try await RepositoryLocalPackageStateService().associationAndPublish(for: remote,
                managedPackageReader: E9ManagedPackageIdentityReader(reader: e9Reader),
                publisher: E9RepositoryCatalogPublisher(adapter: e9Adapter), revision: 1,
                correlationID: "e9-incomplete-association-test")
            XCTFail("E9 must not infer not-installed from an incomplete E8 snapshot")
        } catch let error as RepositoryLocalPackageAssociationError {
            XCTAssertEqual(error, .inventorySnapshotUnavailable)
        }
        let rows = try await store.read(SharedBusinessDataQuery(requester: .e9Repository,
            owner: .e9Repository, kind: .localPackageAssociation, entityID: remote.id))
        XCTAssertTrue(rows.isEmpty)
    }

    func testE8InventoryServiceDoesNotFallBackToItsRepositoryForE6Identity() async throws {
        let repository = try SQLiteInventoryRepository(databaseURL: temporaryURL())
        let service = InventoryManagementService(repository: repository)
        do {
            _ = try await service.managedPackages()
            XCTFail("Cross-domain E6 identity reads must fail closed without the shared reader")
        } catch let error as SharedBusinessDataError {
            XCTAssertEqual(error, .invalidContract)
        }
    }

    func testE6JournalLoadAllIncludesCommittedRecordsForProjectionRepair() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build82-Journal-\(UUID().uuidString)", isDirectory: true)
        let journal = PropertyListE6LifecycleJournalStore(root: root)
        let entry = E6LifecycleJournalEntry(packageIdentifier: "com.example.package", operation: .install,
            state: .committed)
        try await journal.save(entry)
        let all = try await journal.loadAll()
        XCTAssertEqual(all.map(\.journalID), [entry.journalID])
        XCTAssertEqual(all.first?.state.rawValue, E6LifecycleJournalState.committed.rawValue)
    }

    func testE1E2E5E6E7RepositoryAdaptersAreOwnerBoundAndPublishCorrectContracts() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: temporaryURL())
        let publishers = Dictionary(uniqueKeysWithValues: BusinessDataDomain.allCases.map {
            ($0, BusinessDataDomainPublisher(owner: $0, store: store))
        })
        let registry = BusinessDataRepositoryAdapterRegistry(publishers: publishers)
        let cases: [(BusinessDataDomain, SharedBusinessRecordKind)] = [
            (.e1InputProcessing, .inputIdentity), (.e2Conversion, .conversionResult),
            (.e5CompatibilityConfiguration, .plistGeneration),
            (.e6InstallationDeployment, .deploymentState), (.e7EnvironmentManagement, .environmentProfile)
        ]
        for (owner, kind) in cases {
            let adapter = try XCTUnwrap(registry.adapter(for: owner))
            XCTAssertEqual(adapter.owner, owner)
            try await adapter.publish(kind: kind, entityID: "build82-\(owner.rawValue)", revision: 1,
                value: ["owner": owner.rawValue], correlationID: "build82-integration")
            let records = try await store.read(SharedBusinessDataQuery(requester: .e8Inventory,
                owner: owner, kind: kind))
            XCTAssertEqual(records.count, 1)
            XCTAssertEqual(records.first?.provenance.producer, owner)
            XCTAssertTrue(records.first?.hasValidIntegrity == true)
        }
    }
}
