import XCTest
import Foundation
import CSQLite
@testable import InjectManager

final class Build83DomainStorageAndAnalysisTests: XCTestCase {
    func testCompositionCreatesSeparatedDomainStores() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        _ = try ApplicationCompositionRoot(databaseURL: root.appendingPathComponent("legacy-primary.sqlite"))
        for name in ["E6InstallJobs.sqlite", "E6ManagedPackageAuthority.sqlite", "E2Conversion.sqlite", "E8Inventory.sqlite", "E9Repository.sqlite",
                     "E5GeneratedPlist.sqlite", "E3PluginAnalysis.sqlite", "E4ApplicationAnalysis.sqlite",
                     "BICSharedTechnical.sqlite", "SharedBusinessData.sqlite"] {
            XCTAssertTrue(FileManager.default.fileExists(atPath: root.appendingPathComponent(name).path), "Missing \(name)")
        }
    }

    func testE6ManagedPackageAuthorityUsesSeparateDatabaseAndE8IsProjection() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let e6URL = root.appendingPathComponent("E6ManagedPackageAuthority.sqlite")
        let e8URL = root.appendingPathComponent("E8Inventory.sqlite")
        let e6 = try SQLiteE6ManagedPackageRepository(databaseURL: e6URL)
        let e8 = try SQLiteInventoryRepository(databaseURL: e8URL, managedPackageProjectionOnly: true)
        let coordinator = E6ManagedPackageRepositoryCoordinator(authoritative: e6, projection: e8)

        let pluginID = "plugin.build84.split"
        let digest = String(repeating: "c", count: 64)
        let component = ManagedPackageManifestComponent(pluginIdentifier: pluginID, sourceRelativePath: "Split.dylib",
            destinationPath: "/inject/Split.dylib", componentKind: "Dylib", sha256: digest)
        let manifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.build84.split", inputFormat: .dylib,
            pluginIdentifiers: [pluginID], components: [component])
        let deployment = E6DeploymentReceipt(transactionID: "tx-build84-split", completedOperationCount: 1,
            artifacts: [.init(destinationPath: component.destinationPath, backupPath: nil, previousSHA256: nil, installedSHA256: digest)])
        let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier,
            transactionIdentifier: deployment.transactionID, verifiedArtifactSHA256: [component.destinationPath: digest],
            isDeploymentVerified: true, deploymentReceipt: deployment,
            identitySnapshotSHA256: ManagedPluginIdentityDigest.sha256([]))
        let record = ManagedPackageRecord(managedPackageIdentifier: manifest.managedPackageIdentifier, displayName: "Build84 Split",
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: receipt.receiptIdentifier,
            pluginIdentifiers: [pluginID])

        try await coordinator.registerInstalledManagedPackage(record, manifest: manifest, receipt: receipt)
        let authoritativeReceipt = try await coordinator.managedInstallReceipt(packageIdentifier: record.managedPackageIdentifier)
        let projectedPackages = try await e8.managedPackages()
        XCTAssertEqual(authoritativeReceipt?.receiptIdentifier, receipt.receiptIdentifier)
        XCTAssertEqual(authoritativeReceipt?.deploymentReceipt, receipt.deploymentReceipt)
        XCTAssertEqual(authoritativeReceipt?.verifiedArtifactSHA256, receipt.verifiedArtifactSHA256)
        let projectionReceipt = try await e8.managedInstallReceipt(packageIdentifier: record.managedPackageIdentifier)
        XCTAssertNil(projectionReceipt)
        XCTAssertEqual(projectedPackages.map(\.managedPackageIdentifier), [record.managedPackageIdentifier])
        XCTAssertNotEqual(e6URL.standardizedFileURL, e8URL.standardizedFileURL)

        // E8 is only a projection: removing its projection cannot erase the E6 authority receipt.
        try await e8.removeManagedPackage(packageIdentifier: record.managedPackageIdentifier)
        let receiptAfterProjectionRemoval = try await coordinator.managedInstallReceipt(packageIdentifier: record.managedPackageIdentifier)
        XCTAssertEqual(receiptAfterProjectionRemoval?.receiptIdentifier, receipt.receiptIdentifier)
        XCTAssertEqual(receiptAfterProjectionRemoval?.deploymentReceipt, receipt.deploymentReceipt)
        try await coordinator.reconcileInventoryProjection()
        let repairedProjection = try await e8.managedPackages()
        XCTAssertEqual(repairedProjection.map(\.managedPackageIdentifier), [record.managedPackageIdentifier])
    }

    func testBuild83LegacyManagedRecordsMigrateIntoE6AuthorityAndE8Projection() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let legacyURL = root.appendingPathComponent("legacy-primary.sqlite")
        let packageID = "im.managed.build84.migrated"
        let pluginID = "plugin.build84.migrated"
        let digest = String(repeating: "d", count: 64)
        let manifest = ManagedPackageManifest(managedPackageIdentifier: packageID, inputFormat: .dylib,
            pluginIdentifiers: [pluginID], associatedBundleIdentifiers: ["com.example.migrated"],
            components: [.init(pluginIdentifier: pluginID, sourceRelativePath: "Migrated.dylib",
                destinationPath: "/inject/Migrated.dylib", componentKind: "Dylib", sha256: digest)])
        let deployment = E6DeploymentReceipt(transactionID: "tx-build84-migrated", completedOperationCount: 1,
            artifacts: [.init(destinationPath: "/inject/Migrated.dylib", backupPath: nil, previousSHA256: nil, installedSHA256: digest)])
        let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier,
            transactionIdentifier: deployment.transactionID, verifiedArtifactSHA256: ["/inject/Migrated.dylib": digest],
            isDeploymentVerified: true, deploymentReceipt: deployment)
        let record = ManagedPackageRecord(managedPackageIdentifier: packageID, displayName: "Migrated Package",
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: receipt.receiptIdentifier,
            pluginIdentifiers: [pluginID])
        do {
            let legacy = try SQLiteInventoryRepository(databaseURL: legacyURL)
            try await legacy.registerInstalledManagedPackage(record, manifest: manifest, receipt: receipt)
        }

        let composition = try ApplicationCompositionRoot(databaseURL: legacyURL)
        _ = try await composition.recoverAtStartup()
        let authoritativeReceipt = try await composition.e6ManagedPackageRepository.managedInstallReceipt(packageIdentifier: packageID)
        let authoritativeManifest = try await composition.e6ManagedPackageRepository.managedManifest(packageIdentifier: packageID)
        XCTAssertEqual(authoritativeReceipt?.receiptIdentifier, receipt.receiptIdentifier)
        XCTAssertEqual(authoritativeManifest?.manifestIdentifier, manifest.manifestIdentifier)
        XCTAssertEqual(authoritativeManifest?.associatedBundleIdentifiers, ["com.example.migrated"])

        let e8URL = root.appendingPathComponent("E8Inventory.sqlite")
        let e8Projection = try SQLiteInventoryRepository(databaseURL: e8URL, managedPackageProjectionOnly: true)
        let projected = try await e8Projection.managedPackages()
        XCTAssertEqual(projected.map(\.managedPackageIdentifier), [packageID])
        XCTAssertNotEqual(legacyURL.standardizedFileURL, root.appendingPathComponent("E6ManagedPackageAuthority.sqlite").standardizedFileURL)
        XCTAssertNotEqual(root.appendingPathComponent("E6ManagedPackageAuthority.sqlite").standardizedFileURL, e8URL.standardizedFileURL)
    }

    func testBuild83ActiveE8StoreWinsOverOlderLegacyPrimaryDuringE6AuthorityMigration() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let legacyURL = root.appendingPathComponent("legacy-primary.sqlite")
        let e8URL = root.appendingPathComponent("E8Inventory.sqlite")
        let packageID = "im.managed.build84.precedence"

        func fixture(pluginID: String, digest: String, transaction: String, bundle: String)
            -> (ManagedPackageRecord, ManagedPackageManifest, ManagedInstallReceipt) {
            let manifest = ManagedPackageManifest(managedPackageIdentifier: packageID, inputFormat: .dylib,
                pluginIdentifiers: [pluginID], associatedBundleIdentifiers: [bundle],
                components: [.init(pluginIdentifier: pluginID, sourceRelativePath: "Precedence.dylib",
                    destinationPath: "/inject/Precedence.dylib", componentKind: "Dylib", sha256: digest)])
            let deployment = E6DeploymentReceipt(transactionID: transaction, completedOperationCount: 1,
                artifacts: [.init(destinationPath: "/inject/Precedence.dylib", backupPath: nil,
                    previousSHA256: nil, installedSHA256: digest)])
            let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier,
                transactionIdentifier: transaction, verifiedArtifactSHA256: ["/inject/Precedence.dylib": digest],
                isDeploymentVerified: true, deploymentReceipt: deployment)
            let record = ManagedPackageRecord(managedPackageIdentifier: packageID, displayName: "Precedence",
                inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier,
                receiptIdentifier: receipt.receiptIdentifier, pluginIdentifiers: [pluginID])
            return (record, manifest, receipt)
        }
        let legacy = fixture(pluginID: "plugin.legacy", digest: String(repeating: "a", count: 64),
            transaction: "tx-legacy", bundle: "com.example.legacy")
        let current = fixture(pluginID: "plugin.current", digest: String(repeating: "b", count: 64),
            transaction: "tx-current", bundle: "com.example.current")
        do {
            let legacyRepository = try SQLiteInventoryRepository(databaseURL: legacyURL)
            try await legacyRepository.registerInstalledManagedPackage(legacy.0, manifest: legacy.1, receipt: legacy.2)
            let build83E8Repository = try SQLiteInventoryRepository(databaseURL: e8URL)
            try await build83E8Repository.registerInstalledManagedPackage(current.0, manifest: current.1, receipt: current.2)
        }

        let composition = try ApplicationCompositionRoot(databaseURL: legacyURL)
        _ = try await composition.recoverAtStartup()
        let migrated = try await composition.e6ManagedPackageRepository.managedPackages()
        XCTAssertEqual(migrated.count, 1)
        XCTAssertEqual(migrated.first?.pluginIdentifiers, ["plugin.current"])
        XCTAssertEqual(migrated.first?.receiptIdentifier, current.2.receiptIdentifier)
        let migratedManifest = try await composition.e6ManagedPackageRepository.managedManifest(packageIdentifier: packageID)
        XCTAssertEqual(migratedManifest?.associatedBundleIdentifiers, ["com.example.current"])
        let migratedReceipt = try await composition.e6ManagedPackageRepository.managedInstallReceipt(packageIdentifier: packageID)
        XCTAssertEqual(migratedReceipt?.transactionIdentifier, "tx-current")
        let e8Projection = try SQLiteInventoryRepository(databaseURL: e8URL, managedPackageProjectionOnly: true)
        let duplicateReceipt = try await e8Projection.managedInstallReceipt(packageIdentifier: packageID)
        XCTAssertNil(duplicateReceipt)
    }

    func testLegacyTableMigrationIsIdempotentAndPreservesRows() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let legacy = root.appendingPathComponent("legacy.sqlite")
        let target = root.appendingPathComponent("owner.sqlite")
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(legacy.path, &db), SQLITE_OK)
        XCTAssertEqual(sqlite3_exec(db, "CREATE TABLE owned(id TEXT PRIMARY KEY,value TEXT); INSERT INTO owned VALUES('a','preserved');", nil, nil, nil), SQLITE_OK)
        sqlite3_close(db)
        XCTAssertEqual(sqlite3_open(target.path, &db), SQLITE_OK)
        XCTAssertEqual(sqlite3_exec(db, "CREATE TABLE owned(id TEXT PRIMARY KEY,value TEXT);", nil, nil, nil), SQLITE_OK)
        sqlite3_close(db)
        try SQLiteDomainStoreMigration.copyTables(from: legacy, to: target, domain: "test-domain", tables: ["owned"])
        try SQLiteDomainStoreMigration.copyTables(from: legacy, to: target, domain: "test-domain", tables: ["owned"])
        XCTAssertEqual(sqlite3_open(target.path, &db), SQLITE_OK)
        var statement: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(db, "SELECT value FROM owned WHERE id='a'", -1, &statement, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_step(statement), SQLITE_ROW)
        XCTAssertEqual(String(cString: sqlite3_column_text(statement, 0)), "preserved")
        sqlite3_finalize(statement); sqlite3_close(db)
    }

    func testE3E4ConsumeCommittedE8InventoryAndPublishBusinessResults() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let shared = try SQLiteSharedBusinessDataStore(databaseURL: root.appendingPathComponent("shared.sqlite"))
        let access = SharedBusinessDataAccessService(store: shared)
        let e8Publisher = BusinessDataDomainPublisher(owner: .e8Inventory, store: shared)
        let e3Publisher = BusinessDataDomainPublisher(owner: .e3PluginAnalysis, store: shared)
        let e4Publisher = BusinessDataDomainPublisher(owner: .e4ApplicationAnalysis, store: shared)
        let adapters = BusinessDataRepositoryAdapterRegistry(publishers: [
            .e8Inventory: e8Publisher, .e3PluginAnalysis: e3Publisher, .e4ApplicationAnalysis: e4Publisher])
        let e8Adapter = try XCTUnwrap(adapters.adapter(for: .e8Inventory))
        let e3Adapter = try XCTUnwrap(adapters.adapter(for: .e3PluginAnalysis))
        let e4Adapter = try XCTUnwrap(adapters.adapter(for: .e4ApplicationAnalysis))
        let fixture = TestFixtures.url("real-plugin-KSong.dylib")
        let component = InventoryComponent(name: "KSong.dylib", kind: "dylib", path: fixture.path)
        let plugin = InventoryPlugin(identifier: "com.example.ksong", displayName: "KSong", ownership: .packageManager,
            packageKind: .dpkgPackage, components: [component], associatedBundleIdentifiers: ["com.example.music"], isVerified: true)
        let app = InventoryApplication(bundleIdentifier: "com.example.music", displayName: "Music", bundlePath: "/Applications/Music.app",
            isSystemApplication: false, isVerified: true, executableName: "Music", executablePath: "/Applications/Music.app/Music")
        try await E8InventoryRepositoryPublisher(adapter: e8Adapter).publishCommittedSnapshot(
            applications: [app], plugins: [plugin], policy: InventoryInjectionPolicy(), scanID: "scan-build83", revision: 1)
        let core = DefaultBinaryIntelligenceCore()
        let e3UseCase = E3PluginBinaryEvidenceUseCase(core: core)
        let e4UseCase = E4ApplicationBinaryEvidenceUseCase(core: core)
        let e3Repository = try SQLiteE3PluginAnalysisRepository(databaseURL: root.appendingPathComponent("e3.sqlite"))
        let e4Repository = try SQLiteE4ApplicationAnalysisRepository(databaseURL: root.appendingPathComponent("e4.sqlite"))
        let e3Reader = BusinessDataDomainReader(requester: .e3PluginAnalysis, access: access)
        let e4Reader = BusinessDataDomainReader(requester: .e4ApplicationAnalysis, access: access)
        let e3 = E3PluginAnalysisService(repository: e3Repository, inventoryReader: e3Reader, binary: e3UseCase, publisher: e3Adapter)
        let e4 = E4ApplicationAnalysisService(repository: e4Repository, inventoryReader: e4Reader, binary: e4UseCase, publisher: e4Adapter)
        let bytes = try Data(contentsOf: fixture)
        let capabilities: Set<BinaryAnalysisCapability> = [.machOHeader, .loadCommands, .dependencies, .objectiveCSections]
        let pluginRequest = BinaryAnalysisRequest(inputID: component.id, relativePath: component.path, data: bytes, requestedCapabilities: capabilities)
        let pluginResult = try await e3.analyze(pluginIdentifier: plugin.identifier, binaryRequests: [pluginRequest])
        XCTAssertEqual(pluginResult.pluginIdentifier, plugin.identifier)
        XCTAssertFalse(pluginResult.admissionAssessment.isInstallAuthorization)
        let appRequest = BinaryAnalysisRequest(inputID: app.bundleIdentifier, relativePath: app.executablePath!, data: bytes, requestedCapabilities: capabilities)
        let appResult = try await e4.analyze(bundleIdentifier: app.bundleIdentifier, binaryRequests: [appRequest])
        XCTAssertEqual(appResult.relatedPluginIdentifiers, [plugin.identifier])
        let publishedAdmission = try await access.read(.init(requester: .e5CompatibilityConfiguration, owner: .e3PluginAnalysis,
            kind: .pluginAdmission, entityID: plugin.identifier, limit: 1))
        let publishedTarget = try await access.read(.init(requester: .e5CompatibilityConfiguration, owner: .e4ApplicationAnalysis,
            kind: .applicationTarget, entityID: app.bundleIdentifier, limit: 1))
        XCTAssertEqual(publishedAdmission.count, 1)
        XCTAssertEqual(publishedTarget.count, 1)
    }

    func testE3AndE4RepositoriesPersistIndependentAuthoritativeRecords() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let e3 = try SQLiteE3PluginAnalysisRepository(databaseURL: root.appendingPathComponent("e3.sqlite"))
        let e4 = try SQLiteE4ApplicationAnalysisRepository(databaseURL: root.appendingPathComponent("e4.sqlite"))
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let plugin = E3PluginAnalysisRecord(id: "plugin.a", pluginIdentifier: "plugin.a", displayName: "Plugin A",
            packageGroupIdentifier: "loose:plugin.a", componentIdentifiers: ["A.dylib"], sourceInventoryRecordID: "e8-plugin",
            inventoryScanID: "scan", binaryEvidenceReferences: [], diagnostics: [], analysisVersion: "test", analyzedAt: now,
            admissionAssessment: E3PluginAdmissionAssessment(status: .requiresCompatibilityEvaluation, reasons: ["review"]))
        let app = E4ApplicationTargetRecord(id: "com.example.app", bundleIdentifier: "com.example.app", displayName: "App",
            bundlePath: "/Applications/App.app", executablePath: "/Applications/App.app/App", isSystemApplication: false,
            binaryEvidenceReferences: [], sourceInventoryRecordID: "e8-app", inventoryScanID: "scan",
            relatedPluginIdentifiers: ["plugin.a"], diagnostics: [], analyzedAt: now)
        try await e3.save(plugin, revision: 1); try await e4.save(app, revision: 1)
        let savedPlugin = try await e3.find(pluginIdentifier: "plugin.a")
        let savedApp = try await e4.find(bundleIdentifier: "COM.EXAMPLE.APP")
        XCTAssertEqual(savedPlugin, plugin)
        XCTAssertEqual(savedApp, app)
    }
}
