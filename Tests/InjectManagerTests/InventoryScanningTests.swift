import XCTest
import Foundation
import CSQLite
@testable import InjectManager

final class InventoryScanningTests: XCTestCase {
    private func makeE6Receipt(transactionID: String, hashes: [String: String]) -> E6DeploymentReceipt {
        let artifacts = hashes.keys.sorted().map { path in
            E6DeploymentArtifactReceipt(destinationPath: path, backupPath: nil, previousSHA256: nil, installedSHA256: hashes[path]!)
        }
        return E6DeploymentReceipt(transactionID: transactionID, completedOperationCount: artifacts.count,
            verifiedSHA256: artifacts.map(\.installedSHA256), artifacts: artifacts)
    }
    func testInventoryArtifactReaderRejectsFinalSymlinkAndAcceptsRegularFile() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let regular = root.appendingPathComponent("artifact.dylib")
        let target = root.appendingPathComponent("outside.dylib")
        try Data("trusted".utf8).write(to: regular)
        try Data("outside".utf8).write(to: target)
        XCTAssertEqual(try DurablePOSIXFile.readInventoryArtifact(regular), Data("trusted".utf8))
        let link = root.appendingPathComponent("linked.dylib")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        XCTAssertThrowsError(try DurablePOSIXFile.readInventoryArtifact(link))
        XCTAssertNil(try DurablePOSIXFile.readInventoryArtifact(root.appendingPathComponent("missing.dylib")))
    }

    func testSQLiteIntegrityAuditAndOnlineBackup() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let sourceURL = root.appendingPathComponent("inventory.sqlite3")
        let repository = try SQLiteInventoryRepository(databaseURL: sourceURL)
        let app = InventoryApplication(bundleIdentifier: "com.example.backup", displayName: "Backup", bundlePath: "/Backup.app", isSystemApplication: false, isVerified: true)
        try await repository.replaceApplications([app], metadata: .init(source: "backup-fixture", isAuthoritative: true, isComplete: true))
        let report = try await repository.integrityReport()
        XCTAssertTrue(report.isHealthy, "\(report.integrityMessages) / \(report.foreignKeyViolations)")
        let backupURL = root.appendingPathComponent("snapshots/inventory.backup.sqlite3")
        try await repository.createConsistentBackup(at: backupURL)
        let backupRepository = try SQLiteInventoryRepository(databaseURL: backupURL)
        let records = try await backupRepository.applications()
        XCTAssertEqual(records.map(\.bundleIdentifier), ["com.example.backup"])
        let backupReport = try await backupRepository.integrityReport()
        XCTAssertTrue(backupReport.isHealthy)
    }

    func testBoundedApplicationScannerReadsBundleMetadata() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let app = root.appendingPathComponent("Demo.app", isDirectory: true)
        try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
        let executable = app.appendingPathComponent("Demo")
        try Data([0x01, 0x02]).write(to: executable)
        let plist: [String: Any] = ["CFBundleIdentifier": "com.example.demo", "CFBundleDisplayName": "Demo", "CFBundleShortVersionString": "1.2", "CFBundleExecutable": "Demo"]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: app.appendingPathComponent("Info.plist"))
        let scanner = BoundedApplicationInventoryScanner(roots: [root.path], requiredRoots: [])
        let report = try await scanner.scan()
        XCTAssertTrue(report.metadata.isAuthoritative); XCTAssertTrue(report.metadata.isComplete)
        XCTAssertEqual(report.applications.first?.bundleIdentifier, "com.example.demo")
        XCTAssertEqual(report.applications.first?.executableName, "Demo")
        XCTAssertEqual(report.applications.first?.executablePath, executable.path)
        // Fresh scan reads the changed plist immediately; there is no inventory cache.
        let changed: [String: Any] = ["CFBundleIdentifier": "com.example.demo", "CFBundleDisplayName": "Demo Updated", "CFBundleExecutable": "Demo"]
        try PropertyListSerialization.data(fromPropertyList: changed, format: .xml, options: 0).write(to: app.appendingPathComponent("Info.plist"))
        let second = try await scanner.scan()
        XCTAssertEqual(second.applications.first?.displayName, "Demo Updated")
    }

    func testPluginScannerRequiresEnvironmentAndConfirmsDPKGOwnershipFromStatusAndList() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let db = root.appendingPathComponent("dpkg", isDirectory: true)
        let info = db.appendingPathComponent("info", isDirectory: true)
        let inject = root.appendingPathComponent("inject", isDirectory: true)
        try FileManager.default.createDirectory(at: info, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: inject, withIntermediateDirectories: true)
        let dylib = inject.appendingPathComponent("Demo.dylib")
        try Data([0x4d, 0x5a]).write(to: dylib)
        let filter: [String: Any] = ["Filter": ["Bundles": ["com.example.target"]]]
        try PropertyListSerialization.data(fromPropertyList: filter, format: .xml, options: 0).write(to: inject.appendingPathComponent("Demo.plist"))
        try "Package: com.example.tweak\nName: Demo Tweak\nVersion: 1.0\nArchitecture: iphoneos-arm\nAuthor: Example Author\nMaintainer: Example Maintainer\nStatus: install ok installed\n\n".write(to: db.appendingPathComponent("status"), atomically: true, encoding: .utf8)
        try (dylib.path + "\n").write(to: info.appendingPathComponent("com.example.tweak:iphoneos-arm.list"), atomically: true, encoding: .utf8)
        let env = DeviceEnvironmentSnapshot(environment: .rootful, jailbreakRoot: "/", osVersion: "17.0", architecture: "arm64", evidence: [])
        let scanner = DpkgPluginInventoryScanner(dpkgRoots: [db.path], injectionRoots: [inject.path])
        let report = try await scanner.scan(environment: env)
        XCTAssertTrue(report.metadata.isAuthoritative); XCTAssertTrue(report.metadata.isComplete)
        XCTAssertEqual(report.plugins.count, 1); XCTAssertEqual(report.plugins[0].ownership, .packageManager)
        XCTAssertEqual(report.plugins[0].packageIdentifier, "com.example.tweak")
        XCTAssertEqual(report.plugins[0].associatedBundleIdentifiers, ["com.example.target"])
        XCTAssertEqual(report.plugins[0].author, "Example Author")
        XCTAssertEqual(report.plugins[0].maintainer, "Example Maintainer")
        XCTAssertEqual(report.plugins[0].components.count, 2)
    }


    func testPluginScannerRecognizesDisabledFilterPlistAsNativeAssociationWithoutChangingIt() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let db = root.appendingPathComponent("dpkg", isDirectory: true)
        let info = db.appendingPathComponent("info", isDirectory: true)
        let inject = root.appendingPathComponent("inject", isDirectory: true)
        try FileManager.default.createDirectory(at: info, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: inject, withIntermediateDirectories: true)
        let dylib = inject.appendingPathComponent("DisabledDemo.dylib")
        try Data([0x01, 0x02]).write(to: dylib)
        let disabledFilter = inject.appendingPathComponent("DisabledDemo.plist.filterkit-disabled")
        let filter: [String: Any] = ["Filter": ["Bundles": ["com.example.disabled-target"]]]
        try PropertyListSerialization.data(fromPropertyList: filter, format: .xml, options: 0).write(to: disabledFilter)
        try "Package: com.example.disabled\nName: Disabled Demo\nArchitecture: iphoneos-arm64\nStatus: install ok installed\n\n".write(to: db.appendingPathComponent("status"), atomically: true, encoding: .utf8)
        try (dylib.path + "\n").write(to: info.appendingPathComponent("com.example.disabled:iphoneos-arm64.list"), atomically: true, encoding: .utf8)
        let env = DeviceEnvironmentSnapshot(environment: .rootful, jailbreakRoot: "/", osVersion: "18.0", architecture: "arm64", evidence: [])
        let report = try await DpkgPluginInventoryScanner(dpkgRoots: [db.path], injectionRoots: [inject.path]).scan(environment: env)
        XCTAssertEqual(report.plugins.count, 1)
        XCTAssertEqual(report.plugins[0].associatedBundleIdentifiers, ["com.example.disabled-target"])
        XCTAssertTrue(report.plugins[0].components.contains { $0.path == disabledFilter.path && $0.kind == "Filter Plist" })
        XCTAssertTrue(FileManager.default.fileExists(atPath: disabledFilter.path), "Inventory scan must remain read-only")
    }

    func testSQLitePluginRepositoryPersistsComponentsAndExplicitAssociations() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let dylibURL = root.appendingPathComponent("Example.dylib")
        try Data([0xcf, 0xfa, 0xed, 0xfe]).write(to: dylibURL)
        let plugin = InventoryPlugin(identifier: "dpkg:com.example.tweak", displayName: "Example Tweak", packageIdentifier: "com.example.tweak",
            ownership: .packageManager, packageKind: .dpkgPackage,
            components: [InventoryComponent(name: "Example.dylib", kind: "Dylib", path: dylibURL.path)],
            associatedBundleIdentifiers: ["com.example.target"], isVerified: true, author: "Author", maintainer: "Maintainer",
            sourceName: "example-source", packageDatabaseRoot: "/var/lib/dpkg",
            extendedAssociatedBundleIdentifiers: ["com.example.extended"])
        try await repository.replacePlugins([plugin], metadata: .init(source: "fixture", isAuthoritative: true, isComplete: true))
        let loaded = try await repository.plugins()
        XCTAssertEqual(loaded.count, 1)
        XCTAssertEqual(loaded[0].components.first?.path, dylibURL.path)
        XCTAssertEqual(loaded[0].associatedBundleIdentifiers, ["com.example.target"])
        XCTAssertEqual(loaded[0].extendedAssociatedBundleIdentifiers, ["com.example.extended"])
        XCTAssertEqual(loaded[0].author, "Author")
        XCTAssertEqual(loaded[0].maintainer, "Maintainer")
        XCTAssertEqual(loaded[0].sourceName, "example-source")
        XCTAssertEqual(loaded[0].packageDatabaseRoot, "/var/lib/dpkg")
    }


    func testExtendedAssociationAuditSeparatesNativeLinksAndPreservesOrphanApps() {
        let plugin = InventoryPlugin(identifier: "dpkg:com.example.tweak", displayName: "Tweak",
            ownership: .packageManager, packageKind: .dpkgPackage, components: [],
            associatedBundleIdentifiers: ["com.example.native"], isVerified: true)
        let app = InventoryApplication(bundleIdentifier: "com.example.present", displayName: "Present",
            bundlePath: "/Present.app", isSystemApplication: false, isVerified: true)
        let audit = InventoryAssociationIntegrityAuditor().audit(plugins: [plugin], applications: [app], extendedRelations: [
            "DPKG:COM.EXAMPLE.TWEAK": ["COM.EXAMPLE.PRESENT", "com.example.native", "com.example.present", "invalid", "com.example.missing"],
            "com.example.orphan-plugin": ["com.example.orphan-app"]
        ])
        XCTAssertEqual(audit.extendedRelations["dpkg:com.example.tweak"], ["com.example.missing", "com.example.present"])
        XCTAssertEqual(audit.nativeDuplicateCount, 1)
        XCTAssertEqual(audit.invalidRelationCount, 1)
        XCTAssertEqual(audit.orphanPluginIdentifiers, ["com.example.orphan-plugin"])
        XCTAssertEqual(audit.orphanBundleIdentifiers, ["com.example.missing"])
        XCTAssertTrue(audit.hasWarnings)
    }

    func testUnknownEnvironmentStopsPluginScan() async throws {
        let env = DeviceEnvironmentSnapshot.unavailable
        let report = try await DpkgPluginInventoryScanner().scan(environment: env)
        XCTAssertFalse(report.metadata.isAuthoritative); XCTAssertTrue(report.plugins.isEmpty)
    }

    func testSQLiteInventoryPersistsAndPartialScanDoesNotDeleteUnseenRecords() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let appA = InventoryApplication(bundleIdentifier: "com.example.a", displayName: "A", bundlePath: "/A.app", isSystemApplication: false, isVerified: true, executableName: "A", executablePath: "/A.app/A")
        let appB = InventoryApplication(bundleIdentifier: "com.example.b", displayName: "B", bundlePath: "/B.app", isSystemApplication: false, isVerified: true)
        try await repository.replaceApplications([appA, appB], metadata: .init(source: "fixture", isAuthoritative: true, isComplete: true))
        try await repository.replaceApplications([appA], metadata: .init(source: "partial", warnings: ["incomplete"], isAuthoritative: true, isComplete: false))
        let merged = try await repository.applications()
        XCTAssertEqual(Set(merged.map(\.bundleIdentifier)), Set(["com.example.a", "com.example.b"]))
        let reopened = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let reopenedRecords = try await reopened.applications()
        XCTAssertEqual(reopenedRecords.count, 2)
        XCTAssertEqual(reopenedRecords.first(where: { $0.bundleIdentifier == "com.example.a" })?.executablePath, "/A.app/A")
    }


    func testBuild5SQLiteSchemaMigratesWithoutLosingNativeAssociations() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let databaseURL = root.appendingPathComponent("build5.sqlite3")
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(databaseURL.path, &db), SQLITE_OK)
        let legacySQL = """
        PRAGMA foreign_keys=ON;
        CREATE TABLE inventory_schema_migrations(version INTEGER PRIMARY KEY NOT NULL, applied_at REAL NOT NULL);
        INSERT INTO inventory_schema_migrations(version, applied_at) VALUES(1, 1);
        CREATE TABLE inventory_applications(bundle_id TEXT PRIMARY KEY COLLATE NOCASE NOT NULL, display_name TEXT NOT NULL, version TEXT, build_version TEXT, bundle_path TEXT NOT NULL, is_system INTEGER NOT NULL, is_verified INTEGER NOT NULL, updated_at REAL NOT NULL);
        INSERT INTO inventory_applications VALUES('com.example.app','Example','1.0','10','/Example.app',0,1,1);
        CREATE TABLE inventory_plugins(plugin_id TEXT PRIMARY KEY NOT NULL, display_name TEXT NOT NULL, package_id TEXT, version TEXT, architecture TEXT, package_status TEXT, ownership TEXT NOT NULL, package_kind TEXT NOT NULL, is_verified INTEGER NOT NULL, updated_at REAL NOT NULL);
        INSERT INTO inventory_plugins VALUES('dpkg:com.example.tweak','Tweak','com.example.tweak','1.0','iphoneos-arm64','install ok installed','packageManager','dpkgPackage',1,1);
        CREATE TABLE inventory_plugin_components(plugin_id TEXT NOT NULL REFERENCES inventory_plugins(plugin_id) ON DELETE CASCADE, component_path TEXT NOT NULL, component_name TEXT NOT NULL, component_kind TEXT NOT NULL, PRIMARY KEY(plugin_id,component_path));
        INSERT INTO inventory_plugin_components VALUES('dpkg:com.example.tweak','/usr/lib/TweakInject/Tweak.dylib','Tweak.dylib','Dylib');
        CREATE TABLE inventory_plugin_associations(plugin_id TEXT NOT NULL REFERENCES inventory_plugins(plugin_id) ON DELETE CASCADE, bundle_id TEXT NOT NULL COLLATE NOCASE, PRIMARY KEY(plugin_id,bundle_id));
        INSERT INTO inventory_plugin_associations VALUES('dpkg:com.example.tweak','com.example.app');
        CREATE TABLE inventory_scans(scan_id TEXT PRIMARY KEY NOT NULL, inventory_type TEXT NOT NULL, scanned_at REAL NOT NULL, source TEXT NOT NULL, is_authoritative INTEGER NOT NULL, is_complete INTEGER NOT NULL);
        CREATE TABLE inventory_scan_warnings(scan_id TEXT NOT NULL REFERENCES inventory_scans(scan_id) ON DELETE CASCADE, warning_index INTEGER NOT NULL, message TEXT NOT NULL, PRIMARY KEY(scan_id,warning_index));
        """
        XCTAssertEqual(sqlite3_exec(db, legacySQL, nil, nil, nil), SQLITE_OK)
        sqlite3_close(db)

        let repository = try SQLiteInventoryRepository(databaseURL: databaseURL)
        let apps = try await repository.applications()
        let plugins = try await repository.plugins()
        XCTAssertEqual(apps.first?.bundleIdentifier, "com.example.app")
        XCTAssertEqual(plugins.first?.associatedBundleIdentifiers, ["com.example.app"])
        XCTAssertTrue(plugins.first?.extendedAssociatedBundleIdentifiers.isEmpty == true)
    }


    func testDpkgPluginScannerRejectsSymlinkStatusAndPackageList() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let db = root.appendingPathComponent("dpkg", isDirectory: true)
        let info = db.appendingPathComponent("info", isDirectory: true)
        let inject = root.appendingPathComponent("inject", isDirectory: true)
        try FileManager.default.createDirectory(at: info, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: inject, withIntermediateDirectories: true)
        let targetStatus = root.appendingPathComponent("external-status")
        try "Package: com.example.symlink\nName: Symlink\nArchitecture: arm64\nStatus: install ok installed\n\n".write(to: targetStatus, atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(atPath: db.appendingPathComponent("status").path, withDestinationPath: targetStatus.path)
        let env = DeviceEnvironmentSnapshot(environment: .rootful, jailbreakRoot: "/", osVersion: "18.0", architecture: "arm64", evidence: [])
        let statusReport = try await DpkgPluginInventoryScanner(dpkgRoots: [db.path], injectionRoots: [inject.path]).scan(environment: env)
        XCTAssertFalse(statusReport.metadata.isComplete)
        XCTAssertTrue(statusReport.metadata.warnings.contains { $0.contains("status") })
        XCTAssertTrue(statusReport.plugins.isEmpty)

        try FileManager.default.removeItem(at: db.appendingPathComponent("status"))
        try "Package: com.example.symlink\nName: Symlink\nArchitecture: arm64\nStatus: install ok installed\n\n".write(to: db.appendingPathComponent("status"), atomically: true, encoding: .utf8)
        let dylib = inject.appendingPathComponent("Symlink.dylib")
        try Data([0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).write(to: dylib)
        let externalList = root.appendingPathComponent("external.list")
        try (dylib.path + "\n").write(to: externalList, atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(atPath: info.appendingPathComponent("com.example.symlink:arm64.list").path, withDestinationPath: externalList.path)
        let listReport = try await DpkgPluginInventoryScanner(dpkgRoots: [db.path], injectionRoots: [inject.path]).scan(environment: env)
        XCTAssertFalse(listReport.plugins.contains { $0.ownership == .packageManager })
        XCTAssertTrue(listReport.metadata.warnings.contains { $0.contains(".list") })
    }

    func testLegacyPluginSwitchConflictMigratesPackageClosedAndRemovesRuntimeFallback() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let databaseURL = root.appendingPathComponent("legacy-switches.sqlite3")
        let repository = try SQLiteInventoryRepository(databaseURL: databaseURL)
        let first = InventoryPlugin(identifier: "dpkg:com.example.shared:first", displayName: "First", packageIdentifier: "com.example.shared",
            ownership: .packageManager, packageKind: .dpkgPackage, components: [], isVerified: true)
        let second = InventoryPlugin(identifier: "dpkg:com.example.shared:second", displayName: "Second", packageIdentifier: "com.example.shared",
            ownership: .packageManager, packageKind: .dpkgPackage, components: [], isVerified: true)
        try await repository.replacePlugins([first, second], metadata: .init(source: "legacy-fixture", isAuthoritative: true, isComplete: true))
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(databaseURL.path, &db), SQLITE_OK)
        let legacySQL = """
        DELETE FROM inventory_schema_migrations WHERE version=8;
        DELETE FROM package_injection_settings;
        INSERT INTO plugin_injection_settings(plugin_id,global_enabled,updated_at) VALUES
            ('dpkg:com.example.shared:first',1,10),
            ('dpkg:com.example.shared:second',0,11);
        """
        XCTAssertEqual(sqlite3_exec(db, legacySQL, nil, nil, nil), SQLITE_OK)
        sqlite3_close(db)

        let migrated = try SQLiteInventoryRepository(databaseURL: databaseURL)
        let policy = try await migrated.injectionPolicy()
        XCTAssertFalse(policy.globalEnabled(pluginIdentifier: first.identifier))
        XCTAssertFalse(policy.globalEnabled(pluginIdentifier: second.identifier))
        XCTAssertFalse(policy.effectiveEnabled(pluginIdentifier: first.identifier, bundleIdentifier: "com.example.app"))
        XCTAssertFalse(policy.effectiveEnabled(pluginIdentifier: second.identifier, bundleIdentifier: "com.example.app"))

        XCTAssertEqual(sqlite3_open(databaseURL.path, &db), SQLITE_OK)
        var statement: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(db, "SELECT COUNT(*),MIN(minimum_enabled),MAX(maximum_enabled) FROM package_setting_migration_conflicts;", -1, &statement, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_step(statement), SQLITE_ROW)
        XCTAssertEqual(sqlite3_column_int(statement, 0), 1)
        XCTAssertEqual(sqlite3_column_int(statement, 1), 0)
        XCTAssertEqual(sqlite3_column_int(statement, 2), 1)
        sqlite3_finalize(statement)
        sqlite3_close(db)
    }

    func testInventoryScanGateRemovesCancelledWaiter() async throws {
        let gate = InventoryScanGate()
        try await gate.acquire()
        let waiting = Task {
            do {
                try await gate.acquire()
                await gate.release()
                return false
            } catch is CancellationError {
                return true
            }
        }
        waiting.cancel()
        let wasCancelled = try await waiting.value
        XCTAssertTrue(wasCancelled)
        await gate.release()
        try await gate.acquire()
        await gate.release()
    }

    func testCompositionRootExposesInventoryServiceFromApplicationLayer() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let composition = try ApplicationCompositionRoot(databaseURL: root.appendingPathComponent("shared.sqlite3"))
        let records = try await composition.inventory.load()
        XCTAssertTrue(records.applications.isEmpty)
        XCTAssertTrue(records.plugins.isEmpty)
    }

    func testLoosePluginRemainsUnknownAndOutsideManagedControl() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let db = root.appendingPathComponent("dpkg", isDirectory: true)
        let inject = root.appendingPathComponent("inject", isDirectory: true)
        try FileManager.default.createDirectory(at: db, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: inject, withIntermediateDirectories: true)
        try Data([0x7f, 0x45, 0x4c, 0x46]).write(to: inject.appendingPathComponent("Loose.dylib"))
        let env = DeviceEnvironmentSnapshot(environment: .rootless, jailbreakRoot: root.path, osVersion: "18.0", architecture: "arm64", evidence: [])
        let report = try await DpkgPluginInventoryScanner(dpkgRoots: [db.path], injectionRoots: [inject.path]).scan(environment: env)
        XCTAssertEqual(report.plugins.count, 1)
        XCTAssertEqual(report.plugins[0].ownership, .unknown)
        XCTAssertEqual(report.plugins[0].packageKind, .unknown)
        XCTAssertNil(report.plugins[0].managedPackageIdentifier)
    }

    func testManagedPackageRegistrationRequiresVerifiedReceiptAndSupportsMultiplePlugins() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("managed.sqlite3"))
        let plugins = ["plugin:a", "plugin:b"].map { id in
            InventoryPlugin(identifier: id, displayName: id, ownership: .unknown, packageKind: .unknown,
                components: [InventoryComponent(name: id + ".dylib", kind: "Dylib", path: "/inject/" + id + ".dylib")], isVerified: false)
        }
        try await repository.replacePlugins(plugins, metadata: .init(source: "fixture", isAuthoritative: true, isComplete: true))
        let components = [
            ManagedPackageManifestComponent(pluginIdentifier: "plugin:a", sourceRelativePath: "A.dylib", destinationPath: "/inject/A.dylib", componentKind: "Dylib", sha256: String(repeating: "a", count: 64)),
            ManagedPackageManifestComponent(pluginIdentifier: "plugin:b", sourceRelativePath: "B.dylib", destinationPath: "/inject/B.dylib", componentKind: "Dylib", sha256: String(repeating: "b", count: 64))
        ]
        let manifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.test-001", inputFormat: .dylib,
            originalFileName: "two-plugins.zip", pluginIdentifiers: ["plugin:a", "plugin:b"], components: components)
        let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier, transactionIdentifier: "tx-001",
            verifiedArtifactSHA256: ["/inject/A.dylib": String(repeating: "a", count: 64), "/inject/B.dylib": String(repeating: "b", count: 64)], isDeploymentVerified: true,
            deploymentReceipt: makeE6Receipt(transactionID: "tx-001", hashes: ["/inject/A.dylib": String(repeating: "a", count: 64), "/inject/B.dylib": String(repeating: "b", count: 64)]))
        let record = ManagedPackageRecord(managedPackageIdentifier: manifest.managedPackageIdentifier, displayName: "Managed Test",
            originalFileName: manifest.originalFileName, inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: receipt.receiptIdentifier,
            pluginIdentifiers: manifest.pluginIdentifiers)
        try await repository.registerManagedPackage(record, manifest: manifest, receipt: receipt)
        let managed = try await repository.managedPackages()
        XCTAssertEqual(managed.count, 1)
        XCTAssertEqual(managed[0].pluginIdentifiers, ["plugin:a", "plugin:b"])
        let reconstructedManifest = try await repository.managedManifest(packageIdentifier: manifest.managedPackageIdentifier)
        XCTAssertEqual(reconstructedManifest?.manifestIdentifier, manifest.manifestIdentifier)
        XCTAssertEqual(reconstructedManifest?.pluginIdentifiers, manifest.pluginIdentifiers)
        XCTAssertEqual(reconstructedManifest?.components, manifest.components)
        let loaded = try await repository.plugins()
        XCTAssertTrue(loaded.allSatisfy { $0.ownership == .injectManager && $0.packageKind == .managedPackage })
        XCTAssertEqual(Set(loaded.compactMap { $0.managedPackageIdentifier }), ["im.managed.test-001"])
    }

    func testSQLitePersistsManagedPluginIdentityProvenanceAndReceiptDigest() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("identity.sqlite3"))
        let pluginID = "plugin:identity"
        let hash = String(repeating: "d", count: 64)
        let descriptor = ManagedPluginIdentityDescriptor(pluginIdentifier: pluginID, displayName: "Identity Plugin",
            productIdentifier: "debian:com.example.identity", debianPackageIdentifier: "com.example.identity",
            productVersion: "1:2.0-3", architecture: "iphoneos-arm64",
            source: .init(kind: .repositoryDownload, originalFileName: "com.example.identity.deb",
                originalInputSHA256: hash, debianPackageIdentifier: "com.example.identity", debianVersion: "1:2.0-3",
                debianArchitecture: "iphoneos-arm64", repositoryIdentifier: "repo-1", repositoryName: "Example Repo",
                repositoryComponent: "tweaks", packageFilename: "pool/com.example.identity.deb",
                downloadURL: "https://repo.example/pool/com.example.identity.deb", repositoryTrust: .authenticated),
            versionEvidence: [.init(value: "1:2.0-3", kind: .debianPackageVersion, origin: .debianControl,
                confidence: .observed, componentRelativePath: "DEBIAN/control")],
            dylibs: [.init(componentRelativePath: "Demo.dylib", sha256: hash, architecture: "arm64",
                machOUUID: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", installName: "@rpath/Demo.dylib",
                currentVersionRaw: 0x00010203, compatibilityVersionRaw: 0x00010000,
                sourceVersionRaw: "0x0000000000000001", platform: 2, minimumOS: 0x000f0000, analyzerVersion: "test")],
            plists: [.init(componentRelativePath: "Demo.plist", sha256: hash, provenance: .injectManagerGenerated,
                generatorVersion: "0.0.43", analysisEvidenceIdentifier: "analysis-1", targetBundleIdentifiers: ["com.example.target"])])
        let component = ManagedPackageManifestComponent(pluginIdentifier: pluginID, sourceRelativePath: "Demo.dylib",
            destinationPath: "/inject/Demo.dylib", componentKind: "dylib", sha256: hash)
        let manifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.identity", inputFormat: .dylib,
            originalFileName: "com.example.identity.deb", originalInputSHA256: hash, pluginIdentifiers: [pluginID],
            components: [component], pluginIdentityDescriptors: [descriptor])
        let deployment = E6DeploymentReceipt(transactionID: "tx-identity", completedOperationCount: 1,
            backupDirectory: "/backups/tx-identity", verifiedSHA256: [hash],
            artifacts: [.init(destinationPath: component.destinationPath, backupPath: nil, previousSHA256: nil, installedSHA256: hash)])
        let identityDigest = try XCTUnwrap(ManagedPluginIdentityDigest.sha256([descriptor]))
        let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier, transactionIdentifier: "tx-identity",
            verifiedArtifactSHA256: [component.destinationPath: hash], isDeploymentVerified: true,
            deploymentReceipt: deployment, identitySnapshotSHA256: identityDigest)
        let record = ManagedPackageRecord(managedPackageIdentifier: manifest.managedPackageIdentifier, displayName: "Identity Plugin",
            originalFileName: manifest.originalFileName, originalInputSHA256: manifest.originalInputSHA256,
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: receipt.receiptIdentifier,
            pluginIdentifiers: [pluginID], pluginIdentityDescriptors: [descriptor])
        let tamperedReceipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier,
            transactionIdentifier: "tx-identity", verifiedArtifactSHA256: [component.destinationPath: hash],
            isDeploymentVerified: true, deploymentReceipt: deployment, identitySnapshotSHA256: String(repeating: "0", count: 64))
        do {
            try await repository.registerInstalledManagedPackage(record, manifest: manifest, receipt: tamperedReceipt)
            XCTFail("E8 must reject a receipt whose identity digest does not match the Manifest snapshot.")
        } catch let error as ManagedPackageRegistrationError {
            XCTAssertEqual(error, .invalidIdentity)
        }
        try await repository.registerInstalledManagedPackage(record, manifest: manifest, receipt: receipt)
        let loadedRecords = try await repository.managedPackages()
        let loadedRecord = try XCTUnwrap(loadedRecords.first)
        XCTAssertEqual(loadedRecord.pluginIdentityDescriptors, [descriptor])
        let loadedPlugins = try await repository.plugins()
        let loadedPlugin = try XCTUnwrap(loadedPlugins.first(where: { $0.identifier == pluginID }))
        XCTAssertEqual(loadedPlugin.packageIdentifier, "com.example.identity")
        XCTAssertEqual(loadedPlugin.version, "1:2.0-3")
        XCTAssertEqual(loadedPlugin.architecture, "iphoneos-arm64")
        let manifestResult = try await repository.managedManifest(packageIdentifier: manifest.managedPackageIdentifier)
        let loadedManifest = try XCTUnwrap(manifestResult)
        XCTAssertEqual(loadedManifest.pluginIdentityDescriptors, [descriptor])
        let receiptResult = try await repository.managedInstallReceipt(packageIdentifier: manifest.managedPackageIdentifier)
        let loadedReceipt = try XCTUnwrap(receiptResult)
        XCTAssertEqual(loadedReceipt.identitySnapshotSHA256, identityDigest)
    }

    func testManagedReceiptPersistsFullE6DeploymentReceiptForLifecycle() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("receipt-lifecycle.sqlite3"))
        let plugin = InventoryPlugin(identifier: "plugin:receipt", displayName: "Receipt", ownership: .unknown, packageKind: .unknown,
            components: [InventoryComponent(name: "Receipt.dylib", kind: "Dylib", path: "/inject/Receipt.dylib")], isVerified: false)
        try await repository.replacePlugins([plugin], metadata: .init(source: "fixture", isAuthoritative: true, isComplete: true))
        let digest = String(repeating: "e", count: 64)
        let component = ManagedPackageManifestComponent(pluginIdentifier: plugin.identifier, sourceRelativePath: "Receipt.dylib",
            destinationPath: "/inject/Receipt.dylib", componentKind: "Dylib", sha256: digest)
        let manifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.receipt", inputFormat: .dylib,
            pluginIdentifiers: [plugin.identifier], components: [component])
        let deployment = E6DeploymentReceipt(transactionID: "tx-receipt", completedOperationCount: 1,
            backupDirectory: "/backups/tx-receipt", verifiedSHA256: [digest],
            artifacts: [E6DeploymentArtifactReceipt(destinationPath: "/inject/Receipt.dylib", backupPath: nil, previousSHA256: nil, installedSHA256: digest)])
        let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier, transactionIdentifier: "tx-receipt",
            verifiedArtifactSHA256: [component.destinationPath: digest], isDeploymentVerified: true, deploymentReceipt: deployment)
        let record = ManagedPackageRecord(managedPackageIdentifier: manifest.managedPackageIdentifier, displayName: "Receipt",
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: receipt.receiptIdentifier,
            pluginIdentifiers: manifest.pluginIdentifiers)
        try await repository.registerManagedPackage(record, manifest: manifest, receipt: receipt)
        let loaded = try await repository.managedInstallReceipt(packageIdentifier: manifest.managedPackageIdentifier)
        XCTAssertEqual(loaded?.receiptIdentifier, receipt.receiptIdentifier)
        XCTAssertEqual(loaded?.manifestIdentifier, receipt.manifestIdentifier)
        XCTAssertEqual(loaded?.transactionIdentifier, receipt.transactionIdentifier)
        XCTAssertEqual(loaded?.verifiedArtifactSHA256, receipt.verifiedArtifactSHA256)
        XCTAssertEqual(loaded?.isDeploymentVerified, receipt.isDeploymentVerified)
        XCTAssertEqual(loaded?.deploymentReceipt, receipt.deploymentReceipt)
        try await repository.removeManagedPackage(packageIdentifier: manifest.managedPackageIdentifier)
        let packagesAfterRemoval = try await repository.managedPackages()
        let pluginsAfterRemoval = try await repository.plugins()
        XCTAssertTrue(packagesAfterRemoval.isEmpty)
        XCTAssertTrue(pluginsAfterRemoval.isEmpty)
    }

    func testManagedPackageReceiptAndManifestAreAtomicallyReplaced() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("managed-update.sqlite3"))
        let plugin = InventoryPlugin(identifier: "plugin:update", displayName: "Update", ownership: .unknown, packageKind: .unknown,
            components: [InventoryComponent(name: "Update.dylib", kind: "Dylib", path: "/inject/Update.dylib")], isVerified: false)
        try await repository.replacePlugins([plugin], metadata: .init(source: "fixture", isAuthoritative: true, isComplete: true))
        let oldHash = String(repeating: "a", count: 64), newHash = String(repeating: "b", count: 64)
        let oldComponent = ManagedPackageManifestComponent(pluginIdentifier: plugin.identifier, sourceRelativePath: "Update.dylib",
            destinationPath: "/inject/Update.dylib", componentKind: "Dylib", sha256: oldHash)
        let oldManifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.update", inputFormat: .dylib,
            pluginIdentifiers: [plugin.identifier], components: [oldComponent])
        let oldDeployment = E6DeploymentReceipt(transactionID: "tx-old", completedOperationCount: 1,
            artifacts: [.init(destinationPath: oldComponent.destinationPath, backupPath: nil, previousSHA256: nil, installedSHA256: oldHash)])
        let oldReceipt = ManagedInstallReceipt(manifestIdentifier: oldManifest.manifestIdentifier, transactionIdentifier: "tx-old",
            verifiedArtifactSHA256: [oldComponent.destinationPath: oldHash], isDeploymentVerified: true, deploymentReceipt: oldDeployment)
        let oldRecord = ManagedPackageRecord(managedPackageIdentifier: oldManifest.managedPackageIdentifier, displayName: "Managed Update",
            inputFormat: .dylib, manifestIdentifier: oldManifest.manifestIdentifier, receiptIdentifier: oldReceipt.receiptIdentifier,
            pluginIdentifiers: oldManifest.pluginIdentifiers)
        try await repository.registerManagedPackage(oldRecord, manifest: oldManifest, receipt: oldReceipt)

        let newComponent = ManagedPackageManifestComponent(pluginIdentifier: plugin.identifier, sourceRelativePath: "Update-v2.dylib",
            destinationPath: "/inject/Update.dylib", componentKind: "Dylib", sha256: newHash)
        let newManifest = ManagedPackageManifest(managedPackageIdentifier: oldManifest.managedPackageIdentifier, inputFormat: .dylib,
            pluginIdentifiers: [plugin.identifier], components: [newComponent])
        let newDeployment = E6DeploymentReceipt(transactionID: "tx-new", completedOperationCount: 1,
            artifacts: [.init(destinationPath: newComponent.destinationPath, backupPath: "/backups/old", previousSHA256: oldHash, installedSHA256: newHash)])
        let newReceipt = ManagedInstallReceipt(manifestIdentifier: newManifest.manifestIdentifier, transactionIdentifier: "tx-new",
            verifiedArtifactSHA256: [newComponent.destinationPath: newHash], isDeploymentVerified: true, deploymentReceipt: newDeployment)
        let newRecord = ManagedPackageRecord(managedPackageIdentifier: oldRecord.managedPackageIdentifier, displayName: "Managed Update v2",
            version: "2", inputFormat: .dylib, manifestIdentifier: newManifest.manifestIdentifier, receiptIdentifier: newReceipt.receiptIdentifier,
            pluginIdentifiers: newManifest.pluginIdentifiers)
        try await repository.replaceManagedPackage(newRecord, manifest: newManifest, receipt: newReceipt,
            expectedPreviousReceiptIdentifier: oldReceipt.receiptIdentifier)

        let stored = try await repository.managedPackages().first
        let storedReceipt = try await repository.managedInstallReceipt(packageIdentifier: oldRecord.managedPackageIdentifier)
        XCTAssertEqual(stored?.manifestIdentifier, newManifest.manifestIdentifier)
        XCTAssertEqual(stored?.receiptIdentifier, newReceipt.receiptIdentifier)
        XCTAssertEqual(storedReceipt?.deploymentReceipt, newDeployment)
        let plugins = try await repository.plugins()
        XCTAssertEqual(plugins.first?.components.first?.path, newComponent.destinationPath)
        do {
            try await repository.replaceManagedPackage(newRecord, manifest: newManifest, receipt: newReceipt,
                expectedPreviousReceiptIdentifier: oldReceipt.receiptIdentifier)
            XCTFail("A stale previous Receipt must never overwrite the current Managed Package generation")
        } catch {
            let retained = try await repository.managedInstallReceipt(packageIdentifier: oldRecord.managedPackageIdentifier)
            XCTAssertEqual(retained?.receiptIdentifier, newReceipt.receiptIdentifier)
        }
    }

    func testSingleDylibCanBeRegisteredAsItsOwnManagedPackage() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("single-dylib.sqlite3"))
        let plugin = InventoryPlugin(identifier: "plugin:single", displayName: "Single", ownership: .unknown, packageKind: .unknown,
            components: [InventoryComponent(name: "Single.dylib", kind: "Dylib", path: "/inject/Single.dylib")], isVerified: false)
        try await repository.replacePlugins([plugin], metadata: .init(source: "fixture", isAuthoritative: true, isComplete: true))
        let digest = String(repeating: "d", count: 64)
        let component = ManagedPackageManifestComponent(pluginIdentifier: "plugin:single", sourceRelativePath: "Single.dylib",
            destinationPath: "/inject/Single.dylib", componentKind: "Dylib", sha256: digest)
        let manifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.single-dylib", inputFormat: .dylib,
            originalFileName: "Single.dylib", pluginIdentifiers: ["plugin:single"], components: [component])
        let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier, transactionIdentifier: "tx-single",
            verifiedArtifactSHA256: [component.destinationPath: digest], isDeploymentVerified: true,
            deploymentReceipt: makeE6Receipt(transactionID: "tx-single", hashes: [component.destinationPath: digest]))
        let record = ManagedPackageRecord(managedPackageIdentifier: manifest.managedPackageIdentifier, displayName: "Single Dylib",
            originalFileName: manifest.originalFileName, inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier,
            receiptIdentifier: receipt.receiptIdentifier, pluginIdentifiers: manifest.pluginIdentifiers)
        try await repository.registerManagedPackage(record, manifest: manifest, receipt: receipt)
        let loaded = try await repository.plugins()
        XCTAssertEqual(loaded.first?.managedPackageIdentifier, "im.managed.single-dylib")
        XCTAssertEqual(loaded.first?.packageKind, .managedPackage)
    }

    func testManagedPackageReconciliationTracksInstalledModifiedAndMissingArtifacts() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let artifact = root.appendingPathComponent("Managed.dylib")
        let original = Data([0x01, 0x02, 0x03, 0x04])
        try original.write(to: artifact)
        let digest = SHA256Hasher.hash(original)
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("reconcile.sqlite3"))
        let plugin = InventoryPlugin(identifier: "plugin:reconcile", displayName: "Reconcile", ownership: .unknown,
            packageKind: .unknown, components: [InventoryComponent(name: "Managed.dylib", kind: "Dylib", path: artifact.path)], isVerified: false)
        try await repository.replacePlugins([plugin], metadata: .init(source: "fixture", isAuthoritative: true, isComplete: true))
        let component = ManagedPackageManifestComponent(pluginIdentifier: plugin.identifier, sourceRelativePath: "Managed.dylib",
            destinationPath: artifact.path, componentKind: "Dylib", sha256: digest)
        let manifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.reconcile", inputFormat: .dylib,
            pluginIdentifiers: [plugin.identifier], components: [component])
        let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier, transactionIdentifier: "tx-reconcile",
            verifiedArtifactSHA256: [artifact.path: digest], isDeploymentVerified: true,
            deploymentReceipt: makeE6Receipt(transactionID: "tx-reconcile", hashes: [artifact.path: digest]))
        let record = ManagedPackageRecord(managedPackageIdentifier: manifest.managedPackageIdentifier, displayName: "Reconcile",
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: receipt.receiptIdentifier,
            pluginIdentifiers: manifest.pluginIdentifiers)
        try await repository.registerManagedPackage(record, manifest: manifest, receipt: receipt)

        let first = try await repository.reconcileManagedPackages()
        XCTAssertEqual(first.installedCount, 1)
        let afterFirst = try await repository.managedPackages()
        XCTAssertEqual(afterFirst.first?.state, .installed)

        try Data([0x09, 0x08, 0x07]).write(to: artifact)
        let second = try await repository.reconcileManagedPackages()
        XCTAssertEqual(second.modifiedCount, 1)
        let afterSecond = try await repository.managedPackages()
        XCTAssertEqual(afterSecond.first?.state, .modified)

        try FileManager.default.removeItem(at: artifact)
        let third = try await repository.reconcileManagedPackages()
        XCTAssertEqual(third.partiallyMissingCount, 1)
        let afterThird = try await repository.managedPackages()
        XCTAssertEqual(afterThird.first?.state, .partiallyMissing)
        let pluginAfter = try await repository.plugins().first
        XCTAssertEqual(pluginAfter?.managedPackageIdentifier, "im.managed.reconcile", "Missing files must not erase trusted historical Managed identity")
    }

    func testManifestWithoutVerifiedDeploymentReceiptCannotCreateManagedPackage() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("no-receipt.sqlite3"))
        let dylibURL = root.appendingPathComponent("Loose.dylib")
        try Data([0xcf, 0xfa, 0xed, 0xfe]).write(to: dylibURL)
        let plugin = InventoryPlugin(identifier: "plugin:loose", displayName: "Loose", ownership: .unknown, packageKind: .unknown,
            components: [InventoryComponent(name: "Loose.dylib", kind: "Dylib", path: dylibURL.path)], isVerified: false)
        try await repository.replacePlugins([plugin], metadata: .init(source: "fixture", isAuthoritative: true, isComplete: true))
        let component = ManagedPackageManifestComponent(pluginIdentifier: "plugin:loose", sourceRelativePath: "Loose.dylib",
            destinationPath: "/inject/Loose.dylib", componentKind: "Dylib", sha256: String(repeating: "c", count: 64))
        let manifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.pending", inputFormat: .dylib,
            pluginIdentifiers: ["plugin:loose"], components: [component])
        let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier, transactionIdentifier: "tx-pending",
            verifiedArtifactSHA256: [component.destinationPath: component.sha256], isDeploymentVerified: false)
        let record = ManagedPackageRecord(managedPackageIdentifier: manifest.managedPackageIdentifier, displayName: "Pending",
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: receipt.receiptIdentifier,
            pluginIdentifiers: ["plugin:loose"])
        do { try await repository.registerManagedPackage(record, manifest: manifest, receipt: receipt); XCTFail("Unverified receipt must be rejected") }
        catch let error as ManagedPackageRegistrationError { XCTAssertEqual(error, .unverifiedReceipt) }
        let packages = try await repository.managedPackages()
        let loaded = try await repository.plugins()
        XCTAssertTrue(packages.isEmpty)
        XCTAssertEqual(loaded.first?.ownership, .unknown)
    }

    func testApplicationScannerStopsAtConfiguredBundleBudgetAndMarksIncomplete() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        for name in ["One.app", "Two.app", "Three.app"] {
            let app = root.appendingPathComponent(name, isDirectory: true)
            try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
            let info: [String: Any] = ["CFBundleIdentifier": "com.example." + name.replacingOccurrences(of: ".app", with: "").lowercased(), "CFBundleName": name]
            try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Info.plist"))
        }
        let scanner = BoundedApplicationInventoryScanner(roots: [root.path], requiredRoots: [], maximumApplicationBundles: 2)
        let report = try await scanner.scan()
        XCTAssertEqual(report.applications.count, 2)
        XCTAssertFalse(report.metadata.isComplete)
        XCTAssertTrue(report.metadata.warnings.contains { $0.contains("数量上限") })
    }

    func testPluginScannerRecognizesExtensionlessMachOUsingOnlyMagicHeader() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let db = root.appendingPathComponent("dpkg", isDirectory: true)
        let info = db.appendingPathComponent("info", isDirectory: true)
        let inject = root.appendingPathComponent("inject", isDirectory: true)
        try FileManager.default.createDirectory(at: info, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: inject, withIntermediateDirectories: true)
        let binary = inject.appendingPathComponent("NoExtension")
        try Data([0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00, 0x00, 0x00]).write(to: binary)
        try "Package: sample\nStatus: install ok installed\n\n".write(to: db.appendingPathComponent("status"), atomically: true, encoding: .utf8)
        let env = DeviceEnvironmentSnapshot(environment: .rootful, jailbreakRoot: "/", osVersion: "17.0", architecture: "arm64", evidence: [])
        let scanner = DpkgPluginInventoryScanner(dpkgRoots: [db.path], injectionRoots: [inject.path])
        let report = try await scanner.scan(environment: env)
        XCTAssertTrue(report.plugins.contains { $0.components.contains { $0.name == "NoExtension" && $0.kind == "Dylib" } })
    }

    private func temp() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true); return url
    }
}
