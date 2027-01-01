import XCTest
@testable import InjectManager

final class Build125FinalIntegrationRegressionTests: XCTestCase {
    func testE6SharedProjectionFailureAfterE6E8CommitPreservesDeploymentAuthority() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build125-E6-Projection-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let packageID = "im.managed.build125.projection"
        let pluginID = "plugin.build125.projection"
        let component = ManagedPackageManifestComponent(pluginIdentifier: pluginID,
            sourceRelativePath: "Payload.dylib", destinationPath: "/inject/Build125-projection.dylib",
            componentKind: "Dylib", sha256: String(repeating: "b", count: 64))
        let manifest = ManagedPackageManifest(managedPackageIdentifier: packageID, inputFormat: .dylib,
            pluginIdentifiers: [pluginID], components: [component])
        let deployment = E6DeploymentReceipt(transactionID: "tx-build125-projection", completedOperationCount: 1,
            artifacts: [.init(destinationPath: component.destinationPath, backupPath: nil, previousSHA256: nil,
                installedSHA256: component.sha256)])
        let receipt = ManagedInstallReceipt(receiptIdentifier: "receipt-build125-projection",
            manifestIdentifier: manifest.manifestIdentifier, transactionIdentifier: deployment.transactionID,
            verifiedArtifactSHA256: [component.destinationPath: component.sha256],
            isDeploymentVerified: true, deploymentReceipt: deployment)
        let record = ManagedPackageRecord(managedPackageIdentifier: packageID, displayName: "Build125",
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier,
            receiptIdentifier: receipt.receiptIdentifier, pluginIdentifiers: [pluginID])

        let e6 = try SQLiteE6ManagedPackageRepository(databaseURL: root.appendingPathComponent("E6.sqlite"))
        let e8 = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("E8.sqlite"),
            managedPackageProjectionOnly: true)
        let shared = try SQLiteSharedBusinessDataStore(databaseURL: root.appendingPathComponent("Shared.sqlite"))
        // Deliberately bind the publisher to E5 to simulate a miswired production projection.
        let wrongOwnerPublisher = BusinessDataDomainPublisher(owner: .e5CompatibilityConfiguration, store: shared)
        let wrongAdapter = BusinessDataRepositoryPublisherAdapter(owner: .e5CompatibilityConfiguration,
            publisher: wrongOwnerPublisher)
        let sharedPublisher = E6ManagedPackageSharedDataPublisher(repository: e6, adapter: wrongAdapter)
        let coordinator = E6ManagedPackageRepositoryCoordinator(authoritative: e6, projection: e8,
            sharedPublisher: sharedPublisher)

        do {
            try await coordinator.registerInstalledManagedPackage(record, manifest: manifest, receipt: receipt)
            XCTFail("A failed E6 shared projection must be reported, not silently ignored")
        } catch let error as E6E8ManagedPackageConsistencyError {
            guard case .sharedProjectionPublicationFailed = error else {
                return XCTFail("Unexpected consistency error: \(error)")
            }
        }

        let committedReceipt = try await e6.managedInstallReceipt(packageIdentifier: packageID)
        let projectedPackages = try await e8.managedPackages()
        XCTAssertEqual(committedReceipt?.receiptIdentifier, receipt.receiptIdentifier,
            "E6 authoritative receipt must remain committed")
        XCTAssertEqual(projectedPackages.map(\.managedPackageIdentifier), [packageID],
            "E8 projection must remain committed; caller must not roll back verified files")
    }


    func testE9AssociationRefreshMarkerSurvivesRestartAndTracksNewestE8Snapshot() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build125-E9-Refresh-Marker-\\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: root) }
        let first = try SQLiteRepositoryCatalogRepository(databaseURL: root)
        let initiallyProcessed = try await first.lastAssociatedInventoryScanID()
        XCTAssertNil(initiallyProcessed)
        try await first.markAssociatedInventoryScanProcessed(scanID: "e8-scan-1")
        let firstProcessed = try await first.lastAssociatedInventoryScanID()
        XCTAssertEqual(firstProcessed, "e8-scan-1")

        let restarted = try SQLiteRepositoryCatalogRepository(databaseURL: root)
        let restoredProcessed = try await restarted.lastAssociatedInventoryScanID()
        XCTAssertEqual(restoredProcessed, "e8-scan-1")
        try await restarted.markAssociatedInventoryScanProcessed(scanID: "e8-scan-2")
        let secondProcessed = try await restarted.lastAssociatedInventoryScanID()
        XCTAssertEqual(secondProcessed, "e8-scan-2")
    }
}
