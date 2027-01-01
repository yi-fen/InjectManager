import XCTest
@testable import InjectManager

private struct Build62ApplicationScanner: ApplicationInventoryScanning {
    let records: [InventoryApplication]
    func scan() async throws -> ApplicationInventoryScan {
        .init(applications: records,
              metadata: .init(source: "build62-fixture-apps", isAuthoritative: true, isComplete: true))
    }
}

private struct Build62PluginScanner: PluginInventoryScanning {
    let records: [InventoryPlugin]
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> PluginInventoryScan {
        .init(plugins: records,
              metadata: .init(source: "build62-fixture-plugins", isAuthoritative: true, isComplete: true))
    }
}

private struct Build62DPKGScanner: DPKGPackageInventoryScanning {
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> DPKGPackageInventoryScan {
        .init(packages: [], metadata: .init(source: "build62-fixture-dpkg", isAuthoritative: true, isComplete: true))
    }
}

private struct Build62EnvironmentDetector: DeviceEnvironmentDetecting {
    func detect() async -> DeviceEnvironmentSnapshot {
        .init(environment: .rootful, jailbreakRoot: "/", osVersion: "18.0", architecture: "arm64", evidence: [])
    }
}

private actor Build62ScanMetrics {
    private var active = 0
    private var maximum = 0
    private var invocations = 0
    func enter() { active += 1; invocations += 1; maximum = max(maximum, active) }
    func leave() { active -= 1 }
    func snapshot() -> (maximum: Int, invocations: Int) { (maximum, invocations) }
}

private struct Build62SlowApplicationScanner: ApplicationInventoryScanning {
    let metrics: Build62ScanMetrics
    func scan() async throws -> ApplicationInventoryScan {
        await metrics.enter()
        try await Task.sleep(nanoseconds: 60_000_000)
        await metrics.leave()
        return .init(applications: [], metadata: .init(source: "build62-slow", isAuthoritative: true, isComplete: true))
    }
}

final class Build62InventoryIntegrationTests: XCTestCase {
    private func temporaryRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    func testExtendedAssociationSynchronizesApplicationAndPluginInventoryAndKeepsSwitchLayersIndependent() async throws {
        let root = try temporaryRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let appA = InventoryApplication(bundleIdentifier: "com.example.native", displayName: "Native App",
            bundlePath: "/Applications/Native.app", isSystemApplication: false, isVerified: true)
        let appB = InventoryApplication(bundleIdentifier: "com.example.extension", displayName: "Extended App",
            bundlePath: "/Applications/Extended.app", isSystemApplication: false, isVerified: true)
        let dylibURL = root.appendingPathComponent("Tweak.dylib")
        try Data([0xcf, 0xfa, 0xed, 0xfe]).write(to: dylibURL)
        let plugin = InventoryPlugin(identifier: "dpkg:/var/lib/dpkg:com.example.tweak:iphoneos-arm64", displayName: "Tweak",
            packageIdentifier: "com.example.tweak", architecture: "iphoneos-arm64", ownership: .packageManager,
            packageKind: .dpkgPackage, components: [.init(name: "Tweak.dylib", kind: "Dylib", path: dylibURL.path)],
            associatedBundleIdentifiers: [appA.bundleIdentifier], isVerified: true, packageDatabaseRoot: "/var/lib/dpkg")
        try await repository.replaceApplications([appA, appB], metadata: .init(source: "seed-apps", isAuthoritative: true, isComplete: true))
        try await repository.replacePlugins([plugin], metadata: .init(source: "seed-plugins", isAuthoritative: true, isComplete: true))

        let service = InventoryManagementService(repository: repository,
            applicationScanner: Build62ApplicationScanner(records: [appA, appB]),
            pluginScanner: Build62PluginScanner(records: [plugin]), dpkgPackageScanner: Build62DPKGScanner(),
            environmentDetector: Build62EnvironmentDetector())

        // The Package switch is controlled only from the Package list. The APP switch
        // remains a separate APP × Plugin override and is never moved to Plugin detail.
        try await service.setPackageGlobalEnabled(false, pluginIdentifiers: [plugin.identifier])
        try await service.replaceExtendedAssociations([appB.bundleIdentifier], pluginIdentifier: plugin.identifier)

        var loaded = try await service.load()
        XCTAssertEqual(loaded.plugins.first?.extendedAssociatedBundleIdentifiers, [appB.bundleIdentifier])
        XCTAssertTrue(loaded.plugins.contains { $0.extendedAssociatedBundleIdentifiers.contains(appB.bundleIdentifier) })
        XCTAssertEqual(loaded.applications.map(\.bundleIdentifier).sorted(), [appA.bundleIdentifier, appB.bundleIdentifier].sorted())
        var policy = try await service.injectionPolicy()
        XCTAssertFalse(policy.effectiveEnabled(pluginIdentifier: plugin.identifier, bundleIdentifier: appB.bundleIdentifier),
                       "A newly extended APP inherits the Package-off gate by default")
        XCTAssertNil(policy.appOverride(pluginIdentifier: plugin.identifier, bundleIdentifier: appB.bundleIdentifier),
                     "Adding an extension must not manufacture an APP override")

        try await service.setPackageGlobalEnabled(true, pluginIdentifiers: [plugin.identifier])
        policy = try await service.injectionPolicy()
        XCTAssertTrue(policy.effectiveEnabled(pluginIdentifier: plugin.identifier, bundleIdentifier: appB.bundleIdentifier))
        try await service.setApplicationPluginEnabled(false, pluginIdentifier: plugin.identifier, bundleIdentifier: appB.bundleIdentifier)

        // A subsequent unified APP + Plugin + DPKG scan must preserve the user extension,
        // refresh both page projections from the same persisted relationship, and retain
        // the independent Package and APP switch states.
        let scan = try await service.scanInventory()
        XCTAssertTrue(scan.isComplete)
        loaded = try await service.load()
        let refreshedPlugin = try XCTUnwrap(loaded.plugins.first)
        XCTAssertEqual(refreshedPlugin.extendedAssociatedBundleIdentifiers, [appB.bundleIdentifier])
        let pluginsForExtendedApp = loaded.plugins.filter {
            ($0.associatedBundleIdentifiers + $0.extendedAssociatedBundleIdentifiers)
                .contains { $0.caseInsensitiveCompare(appB.bundleIdentifier) == .orderedSame }
        }
        XCTAssertEqual(pluginsForExtendedApp.map(\.identifier), [plugin.identifier],
                       "The Applications page association badge and Plugin Package association count must derive from the same relation")
        policy = try await service.injectionPolicy()
        XCTAssertTrue(policy.globalEnabled(pluginIdentifier: plugin.identifier))
        XCTAssertFalse(policy.effectiveEnabled(pluginIdentifier: plugin.identifier, bundleIdentifier: appB.bundleIdentifier))
        XCTAssertEqual(policy.appOverride(pluginIdentifier: plugin.identifier, bundleIdentifier: appB.bundleIdentifier), false)
    }

    func testNewPluginDiscoveredInExistingPackageInheritsPackageSwitchDuringUnifiedScan() async throws {
        let root = try temporaryRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let first = InventoryPlugin(identifier: "dpkg:/var/lib/dpkg:com.example.bundle:iphoneos-arm64:first", displayName: "First",
            packageIdentifier: "com.example.bundle", architecture: "iphoneos-arm64", ownership: .packageManager,
            packageKind: .dpkgPackage, components: [], isVerified: true, packageDatabaseRoot: "/var/lib/dpkg")
        let second = InventoryPlugin(identifier: "dpkg:/var/lib/dpkg:com.example.bundle:iphoneos-arm64:second", displayName: "Second",
            packageIdentifier: "com.example.bundle", architecture: "iphoneos-arm64", ownership: .packageManager,
            packageKind: .dpkgPackage, components: [], isVerified: true, packageDatabaseRoot: "/var/lib/dpkg")
        try await repository.replacePlugins([first], metadata: .init(source: "seed", isAuthoritative: true, isComplete: true))
        try await repository.setPackageGlobalEnabled(false, pluginIdentifiers: [first.identifier])
        let service = InventoryManagementService(repository: repository,
            applicationScanner: Build62ApplicationScanner(records: []),
            pluginScanner: Build62PluginScanner(records: [first, second]), dpkgPackageScanner: Build62DPKGScanner(),
            environmentDetector: Build62EnvironmentDetector())
        _ = try await service.scanInventory()
        let policy = try await service.injectionPolicy()
        XCTAssertFalse(policy.globalEnabled(pluginIdentifier: first.identifier))
        XCTAssertFalse(policy.globalEnabled(pluginIdentifier: second.identifier),
                       "New Plugin children of an existing Package must immediately inherit the Package-level state")
    }

    func testConcurrentWholeInventoryScansAreSerialized() async throws {
        let root = try temporaryRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let metrics = Build62ScanMetrics()
        let service = InventoryManagementService(repository: repository,
            applicationScanner: Build62SlowApplicationScanner(metrics: metrics),
            pluginScanner: Build62PluginScanner(records: []), dpkgPackageScanner: Build62DPKGScanner(),
            environmentDetector: Build62EnvironmentDetector())
        async let first = service.scanInventory()
        async let second = service.scanInventory()
        _ = try await (first, second)
        let result = await metrics.snapshot()
        XCTAssertEqual(result.invocations, 2)
        XCTAssertEqual(result.maximum, 1, "Overlapping page refreshes must not publish stale inventory over a newer scan")
    }

    func testApplicationScannerRejectsSymlinkedInfoPlist() async throws {
        let root = try temporaryRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let app = root.appendingPathComponent("Symlinked.app", isDirectory: true)
        try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
        let outside = root.appendingPathComponent("outside.plist")
        let plist: [String: Any] = ["CFBundleIdentifier": "com.example.symlink", "CFBundleDisplayName": "Symlink"]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: outside)
        try FileManager.default.createSymbolicLink(at: app.appendingPathComponent("Info.plist"), withDestinationURL: outside)
        let report = try await BoundedApplicationInventoryScanner(roots: [root.path], requiredRoots: []).scan()
        XCTAssertTrue(report.applications.isEmpty)
        XCTAssertTrue(report.metadata.warnings.contains { $0.contains("Info.plist") })
        XCTAssertFalse(report.metadata.isComplete)
    }
}
