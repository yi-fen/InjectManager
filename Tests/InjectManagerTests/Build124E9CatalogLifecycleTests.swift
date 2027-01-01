import XCTest
@testable import InjectManager

final class Build124E9CatalogLifecycleTests: XCTestCase {
    func testCatalogMutationsCreateDurableDirtyOutboxAndGenerationGuardedAcknowledgement() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build124-E9-Outbox-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: root) }
        let catalog = try SQLiteRepositoryCatalogRepository(databaseURL: root)
        let repository = RepositoryRecord(name: "Test", baseURL: "https://repo.example.test", isEnabled: true)

        try await catalog.upsert(repository)
        var pending = try await catalog.pendingCatalogMutationRepositories()
        XCTAssertEqual(pending.count, 1)
        let firstGeneration = try XCTUnwrap(pending.first?.generation)

        try await catalog.acknowledgeCatalogMutation(repositoryID: repository.id, generation: firstGeneration)
        var hasPending = try await catalog.hasPendingCatalogMutations()
        XCTAssertFalse(hasPending)

        var editedRepository = repository
        editedRepository.name = "Test edited"
        try await catalog.upsert(editedRepository)
        pending = try await catalog.pendingCatalogMutationRepositories()
        XCTAssertEqual(pending.count, 1)
        let generationBeforeRefresh = try XCTUnwrap(pending.first?.generation)

        let package = RepositoryPackageRecord(repositoryID: repository.id, repositoryName: editedRepository.name,
            packageIdentifier: "org.example.package", name: "Example", version: "1.0", architecture: "iphoneos-arm64",
            section: "Tweaks", maintainer: nil, author: nil, description: nil, filename: "example.deb",
            size: 10, sha256: String(repeating: "a", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "https://repo.example.test/example.deb")!, trust: .authenticated)
        try await catalog.replacePackages(repositoryID: repository.id, records: [package])
        pending = try await catalog.pendingCatalogMutationRepositories()
        let generationAfterRefresh = try XCTUnwrap(pending.first?.generation)
        XCTAssertGreaterThan(generationAfterRefresh, generationBeforeRefresh)

        // Acknowledging an older generation must not erase a mutation committed afterwards.
        try await catalog.acknowledgeCatalogMutation(repositoryID: repository.id, generation: generationBeforeRefresh)
        hasPending = try await catalog.hasPendingCatalogMutations()
        XCTAssertTrue(hasPending)
        try await catalog.acknowledgeCatalogMutation(repositoryID: repository.id, generation: generationAfterRefresh)
        hasPending = try await catalog.hasPendingCatalogMutations()
        XCTAssertFalse(hasPending)

        try await catalog.remove(identifier: repository.id)
        hasPending = try await catalog.hasPendingCatalogMutations()
        XCTAssertTrue(hasPending)
    }

    func testE9CatalogAndAssociationProjectionsDoNotCreateE8FeedbackInvalidations() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build124-E9-NoLoop-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: root)
        let publisher = BusinessDataDomainPublisher(owner: .e9Repository, store: store)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        for kind in [SharedBusinessRecordKind.repositoryDefinition, .remoteCatalogPackage, .localPackageAssociation] {
            let record = SharedBusinessDataRecord(id: "\(kind.rawValue):e9:r1", kind: kind,
                entityID: "e9-test-\(kind.rawValue)", schemaVersion: 1, revision: 1,
                createdAt: now, updatedAt: now,
                provenance: .init(producer: .e9Repository, producerComponent: "Build124Lifecycle"),
                payload: Data("{}".utf8))
            try await publisher.publish(record)
        }
        for consumer in BusinessDataDomain.allCases {
            let pending = try await store.pendingInvalidations(for: consumer, limit: 100)
            XCTAssertTrue(pending.isEmpty,
                "E9 output projection must not create a downstream feedback loop for \(consumer.rawValue)")
        }
    }
}
