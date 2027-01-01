import XCTest
@testable import InjectManager

final class Build109DualExecutionReceiptInventoryHandoffTests: XCTestCase {
    private func intent(_ operation: InstallJobOperation = .install) -> DPKGExecutionIntent {
        DPKGExecutionIntent(jobID: InstallJobID("build109-\(operation.rawValue)"), operation: operation,
            packageIdentifier: "org.example.package", requestedVersion: "2.0", previousVersion: "1.0",
            architecture: "iphoneos-arm64", phase: .inventoryCommitting)
    }

    private func row(version: String = "2.0", architecture: String = "iphoneos-arm64",
                     state: DPKGPackageCurrentState = .installed) -> InventoryDPKGPackage {
        InventoryDPKGPackage(packageIdentifier: "org.example.package", displayName: "Example",
            version: version, architecture: architecture, status: "install ok installed", currentState: state,
            packageDatabaseRoot: "/var/lib/dpkg")
    }

    func testDPKGCommitRequiresExactE8PackageVersionAndArchitecture() {
        XCTAssertTrue(DPKGInventoryHandoffVerifier.verify(intent: intent(), packages: [row()]).isConsistent)
        XCTAssertFalse(DPKGInventoryHandoffVerifier.verify(intent: intent(), packages: [row(version: "1.9")]).isConsistent)
        XCTAssertFalse(DPKGInventoryHandoffVerifier.verify(intent: intent(), packages: [row(architecture: "iphoneos-arm")]).isConsistent)
        XCTAssertFalse(DPKGInventoryHandoffVerifier.verify(intent: intent(), packages: []).isConsistent)
        XCTAssertFalse(DPKGInventoryHandoffVerifier.verify(intent: intent(), packages: [row(), row()]).isConsistent)
    }

    func testDPKGUninstallCommitRequiresNoInstalledE8Row() {
        let uninstall = intent(.uninstall)
        XCTAssertTrue(DPKGInventoryHandoffVerifier.verify(intent: uninstall, packages: []).isConsistent)
        XCTAssertTrue(DPKGInventoryHandoffVerifier.verify(intent: uninstall,
            packages: [row(state: .configFiles)]).isConsistent)
        XCTAssertFalse(DPKGInventoryHandoffVerifier.verify(intent: uninstall, packages: [row()]).isConsistent)
    }

    func testManagedReceiptIdentityConflictCannotBeTreatedAsRetry() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let plugin = "plugin.build109.conflict"
        let package = "im.managed.build109.conflict"
        let component = ManagedPackageManifestComponent(pluginIdentifier: plugin, sourceRelativePath: "Payload.dylib",
            destinationPath: "/inject/Build109-conflict.dylib", componentKind: "Dylib", sha256: String(repeating: "a", count: 64))
        let manifest = ManagedPackageManifest(managedPackageIdentifier: package, inputFormat: .dylib,
            pluginIdentifiers: [plugin], components: [component])
        let deployment = E6DeploymentReceipt(transactionID: "tx-build109-conflict", completedOperationCount: 1,
            artifacts: [.init(destinationPath: component.destinationPath, backupPath: nil, previousSHA256: nil,
                installedSHA256: component.sha256)])
        let receipt = ManagedInstallReceipt(receiptIdentifier: "receipt-original", manifestIdentifier: manifest.manifestIdentifier,
            transactionIdentifier: deployment.transactionID, verifiedArtifactSHA256: [component.destinationPath: component.sha256],
            isDeploymentVerified: true, deploymentReceipt: deployment)
        let record = ManagedPackageRecord(managedPackageIdentifier: package, displayName: "Conflict",
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier,
            receiptIdentifier: receipt.receiptIdentifier, pluginIdentifiers: [plugin])
        let e6 = try SQLiteE6ManagedPackageRepository(databaseURL: root.appendingPathComponent("E6.sqlite"))
        let e8 = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("E8.sqlite"), managedPackageProjectionOnly: true)
        let coordinator = E6ManagedPackageRepositoryCoordinator(authoritative: e6, projection: e8)
        try await coordinator.registerInstalledManagedPackage(record, manifest: manifest, receipt: receipt)
        let conflictingReceipt = ManagedInstallReceipt(receiptIdentifier: "receipt-other", manifestIdentifier: manifest.manifestIdentifier,
            transactionIdentifier: deployment.transactionID, verifiedArtifactSHA256: [component.destinationPath: component.sha256],
            isDeploymentVerified: true, deploymentReceipt: deployment)
        let conflictingRecord = ManagedPackageRecord(managedPackageIdentifier: package, displayName: "Conflict",
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier,
            receiptIdentifier: conflictingReceipt.receiptIdentifier, pluginIdentifiers: [plugin])
        do {
            try await coordinator.registerInstalledManagedPackage(conflictingRecord, manifest: manifest, receipt: conflictingReceipt)
            XCTFail("Conflicting authoritative receipt must not be accepted as an idempotent retry")
        } catch let error as E6E8ManagedPackageConsistencyError {
            guard case .authoritativeIdentityConflict = error else { return XCTFail("Unexpected error: \(error)") }
        }
        let persistedReceipt = try await e6.managedInstallReceipt(packageIdentifier: package)
        XCTAssertEqual(persistedReceipt?.receiptIdentifier, receipt.receiptIdentifier)
    }
}
