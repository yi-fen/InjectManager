import XCTest
@testable import InjectManager

final class Build123BusinessOwnershipRemediationTests: XCTestCase {
    func testE1PublishesCompleteAnalysisForE2Reuse() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build123-E1-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let shared = try SQLiteSharedBusinessDataStore(databaseURL: root.appendingPathComponent("shared.sqlite"))
        let e1Adapter = BusinessDataRepositoryPublisherAdapter(owner: .e1InputProcessing,
            publisher: BusinessDataDomainPublisher(owner: .e1InputProcessing, store: shared))
        let jobsRepository = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite"))
        let jobs = InstallJobOrchestrator(repository: jobsRepository)
        let intakeService = E1InputIntakeService(stagingRoot: root.appendingPathComponent("Staged"), jobs: jobs, publisher: e1Adapter)
        let intake = try await intakeService.accept([TestFixtures.url("native-pair.zip")], suggestedTargetBundleIdentifier: "com.example.target")
        let gateway = BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore())
        let analysisService = E1PackageAnalysisService(binaryEvidenceProvider: gateway, dyldCacheGateway: gateway,
            jobs: jobs, publisher: e1Adapter)
        let analysis = try await analysisService.analyze(intake)
        let e2Reader = BusinessDataDomainReader(requester: .e2Conversion, access: SharedBusinessDataAccessService(store: shared))
        let rows = try await e2Reader.read(SharedBusinessDataQuery(requester: .e2Conversion,
            owner: .e1InputProcessing, kind: .inputAnalysis, entityID: intake.manifest.batchIdentifier, limit: 1))
        XCTAssertEqual(rows.count, 1)
        let published = try JSONDecoder.businessDataDecoder.decode(E1PackageAnalysisResult.self, from: XCTUnwrap(rows.first).payload)
        XCTAssertEqual(published, analysis)
        XCTAssertEqual(published.inputManifestDigest, intake.manifest.evidenceDigest)
        XCTAssertEqual(published.components, analysis.components)
    }

    func testE8ManagedIdentityReadUsesE8RequesterIdentityAndPagination() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build123-E8-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: root.appendingPathComponent("shared.sqlite"))
        let publisher = BusinessDataDomainPublisher(owner: .e6InstallationDeployment, store: store)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        for index in 0..<503 {
            let managed = ManagedPackageRecord(managedPackageIdentifier: "managed-\(index)", displayName: "Managed \(index)",
                inputFormat: .dylib, manifestIdentifier: "manifest-\(index)", receiptIdentifier: "receipt-\(index)",
                pluginIdentifiers: ["plugin.\(index)"], installedAt: now, updatedAt: now)
            let record = SharedBusinessDataRecord(id: String(format: "installation.managed-package:%04d", index),
                kind: .managedPackageIdentity, entityID: "managed-\(index)", schemaVersion: 1, revision: 1,
                createdAt: now.addingTimeInterval(Double(index)), updatedAt: now.addingTimeInterval(Double(index)),
                provenance: .init(producer: .e6InstallationDeployment, producerComponent: "Build123"),
                payload: try JSONEncoder.businessDataEncoder.encode(managed))
            try await publisher.publish(record)
        }
        let e8Reader = BusinessDataDomainReader(requester: .e8Inventory, access: SharedBusinessDataAccessService(store: store))
        let inventoryRepository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite"), managedPackageProjectionOnly: true)
        let service = InventoryManagementService(repository: inventoryRepository, e6SharedDataReader: e8Reader)
        let values = try await service.managedPackages()
        XCTAssertEqual(values.count, 503)
    }
}
