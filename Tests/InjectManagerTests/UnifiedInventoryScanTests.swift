import XCTest
@testable import InjectManager

private struct FixtureApplicationScanner: ApplicationInventoryScanning {
    func scan() async throws -> ApplicationInventoryScan {
        let app = InventoryApplication(bundleIdentifier: "com.example.target", displayName: "Target",
            bundlePath: "/Applications/Target.app", isSystemApplication: false, isVerified: true)
        return .init(applications: [app], metadata: .init(source: "fixture-apps", isAuthoritative: true, isComplete: true))
    }
}

private enum FixturePluginFile {
    static let path = "/tmp/InjectManagerTests-FixtureTweak.dylib"

    static func ensureExists() throws {
        if !FileManager.default.fileExists(atPath: path) {
            try Data([0xcf, 0xfa, 0xed, 0xfe]).write(to: URL(fileURLWithPath: path))
        }
    }
}

private struct FixturePluginScanner: PluginInventoryScanning {
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> PluginInventoryScan {
        try FixturePluginFile.ensureExists()
        let plugin = InventoryPlugin(identifier: "dpkg:com.example.tweak", displayName: "Tweak",
            packageIdentifier: "com.example.tweak", ownership: .packageManager, packageKind: .dpkgPackage,
            components: [InventoryComponent(name: "Tweak.dylib", kind: "Dylib", path: FixturePluginFile.path)],
            associatedBundleIdentifiers: ["COM.EXAMPLE.TARGET"], isVerified: true)
        return .init(plugins: [plugin], metadata: .init(source: "fixture-plugins", isAuthoritative: true, isComplete: true))
    }
}

private struct FixtureDPKGPackageScanner: DPKGPackageInventoryScanning {
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> DPKGPackageInventoryScan {
        let package = InventoryDPKGPackage(packageIdentifier: "com.example.system", displayName: "System Package",
            version: "1.0", architecture: "iphoneos-arm64", status: "install ok installed", currentState: .installed,
            packageDatabaseRoot: "/var/lib/dpkg")
        return .init(packages: [package], metadata: .init(source: "fixture-dpkg-packages", isAuthoritative: true, isComplete: true))
    }
}

private struct FixtureEnvironmentDetector: DeviceEnvironmentDetecting {
    func detect() async -> DeviceEnvironmentSnapshot {
        .init(environment: .rootful, jailbreakRoot: "/", osVersion: "18.0", architecture: "arm64", evidence: [])
    }
}


private actor ScanSessionRecorder {
    private var values: [BinaryIntelligenceScanSession] = []
    func append(_ value: BinaryIntelligenceScanSession) { values.append(value) }
    func snapshot() -> [BinaryIntelligenceScanSession] { values }
}

private struct SessionCapturingBinaryDiscovery: InventoryBinaryDiscovering {
    let recorder: ScanSessionRecorder
    func enrich(applications: [InventoryApplication], plugins: [InventoryPlugin]) async -> InventoryBinaryDiscoveryResult {
        .init(applications: applications, plugins: plugins)
    }
    func enrich(applications: [InventoryApplication], plugins: [InventoryPlugin],
                scanSession: BinaryIntelligenceScanSession) async -> InventoryBinaryDiscoveryResult {
        await recorder.append(scanSession)
        return .init(applications: applications, plugins: plugins)
    }
    func analyzeOnDemand(paths: [String], ownerIdentity: String, consumer: BinaryIntelligenceConsumer,
                         capabilities: Set<BinaryAnalysisCapability>, scanSession: BinaryIntelligenceScanSession) async -> [InventoryBinaryEvidencePresentation] {
        await recorder.append(scanSession)
        return []
    }
}

final class UnifiedInventoryScanTests: XCTestCase {
    func testOneUnifiedScanPersistsBothDomainsAndJoinsAssociationFacts() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let service = InventoryManagementService(repository: repository,
            applicationScanner: FixtureApplicationScanner(), pluginScanner: FixturePluginScanner(),
            dpkgPackageScanner: FixtureDPKGPackageScanner(), environmentDetector: FixtureEnvironmentDetector())

        let report = try await service.scanInventory()
        XCTAssertTrue(report.isAuthoritative)
        XCTAssertTrue(report.isComplete)
        XCTAssertEqual(report.applications.count, 1)
        XCTAssertEqual(report.plugins.count, 1)
        XCTAssertEqual(report.dpkgPackageCount, 1)
        let persistedDPKGPackages = try await repository.dpkgPackages()
        XCTAssertEqual(persistedDPKGPackages.map(\.packageIdentifier), ["com.example.system"])
        let persistedApps = try await repository.applications()
        XCTAssertEqual(persistedApps.map(\.bundleIdentifier), ["com.example.target"])
        let plugins = try await repository.plugins()
        XCTAssertEqual(plugins.first?.associatedBundleIdentifiers, ["com.example.target"])
        let completeness = try await repository.inventorySnapshotCompleteness()
        XCTAssertEqual(completeness, InventorySnapshotCompleteness(isAuthoritative: true, isComplete: true))
        XCTAssertTrue(report.warnings.isEmpty)
    }

    func testUnifiedScanUsesDistinctIdentifiersAndDefersBinaryEnrichmentToDetailRequests() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let recorder = ScanSessionRecorder()
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let service = InventoryManagementService(repository: repository,
            applicationScanner: FixtureApplicationScanner(), pluginScanner: FixturePluginScanner(),
            dpkgPackageScanner: FixtureDPKGPackageScanner(), environmentDetector: FixtureEnvironmentDetector(),
            binaryDiscovery: SessionCapturingBinaryDiscovery(recorder: recorder))
        let first = try await service.scanInventory(trigger: .pageEntry)
        let second = try await service.scanInventory(trigger: .userRefresh)
        XCTAssertNotEqual(first.scanIdentifier, second.scanIdentifier)
        let listSessions = await recorder.snapshot()
        XCTAssertTrue(listSessions.isEmpty, "Inventory list scanning must not run deferred BIC enrichment")

        let plugin = try XCTUnwrap(second.plugins.first)
        _ = await service.analyzePluginDetail(plugin)
        let detailSessions = await recorder.snapshot()
        XCTAssertEqual(detailSessions.count, 1)
        XCTAssertEqual(detailSessions.first?.trigger, .detailEntry)
    }

    func testPackageDetailSharesOneSessionAndDeduplicatesPluginIdentities() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let recorder = ScanSessionRecorder()
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let service = InventoryManagementService(repository: repository, binaryDiscovery: SessionCapturingBinaryDiscovery(recorder: recorder))
        let component = InventoryComponent(name: "One.dylib", kind: "Dylib", path: "/tmp/One.dylib")
        let first = InventoryPlugin(identifier: "plugin.one", displayName: "One", ownership: .unknown, packageKind: .unknown, components: [component], isVerified: false)
        let duplicate = InventoryPlugin(identifier: "PLUGIN.ONE", displayName: "One duplicate", ownership: .unknown, packageKind: .unknown, components: [component], isVerified: false)
        let second = InventoryPlugin(identifier: "plugin.two", displayName: "Two", ownership: .unknown, packageKind: .unknown, components: [component], isVerified: false)
        let result = await service.analyzePackageDetail([second, first, duplicate])
        XCTAssertEqual(Set(result.keys), ["plugin.one", "plugin.two"])
        let sessions = await recorder.snapshot()
        XCTAssertEqual(sessions.count, 2)
        XCTAssertEqual(Set(sessions.map(\.identifier)).count, 1)
        XCTAssertTrue(sessions.allSatisfy { $0.trigger == .detailEntry })
    }

    func testScanBatchFailureDoesNotPublishAnyDomain() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let database = root.appendingPathComponent("inventory.sqlite3")
        let repository = try SQLiteInventoryRepository(databaseURL: database)
        let original = InventoryApplication(bundleIdentifier: "com.example.original", displayName: "Original",
            bundlePath: "/Applications/Original.app", isSystemApplication: false, isVerified: true)
        try await repository.replaceApplications([original], metadata: .init(source: "seed", isAuthoritative: true, isComplete: true))
        let originalDPKG = InventoryDPKGPackage(packageIdentifier: "com.example.original", displayName: "Original DPKG",
            version: "1.0", architecture: "iphoneos-arm64", status: "install ok installed", currentState: .installed,
            packageDatabaseRoot: "/var/lib/dpkg")
        try await repository.replaceDPKGPackages([originalDPKG], metadata: .init(source: "seed", isAuthoritative: true, isComplete: true))
        let originalPlugin = InventoryPlugin(identifier: "com.example.original.plugin", displayName: "Original Plugin",
            packageIdentifier: "com.example.original", ownership: .packageManager, packageKind: .dpkgPackage,
            components: [.init(name: "Original.dylib", kind: "Dylib", path: "/usr/lib/Original.dylib")],
            isVerified: true, packageDatabaseRoot: "/var/lib/dpkg")
        try await repository.replacePlugins([originalPlugin], metadata: .init(source: "seed", isAuthoritative: true, isComplete: true))
        let seededPlugins = try await repository.plugins()
        XCTAssertEqual(seededPlugins.map(\.identifier), ["com.example.original.plugin"])

        let replacement = InventoryApplication(bundleIdentifier: "com.example.replacement", displayName: "Replacement",
            bundlePath: "/Applications/Replacement.app", isSystemApplication: false, isVerified: true)
        let duplicateComponent = InventoryComponent(name: "Same.dylib", kind: "Dylib", path: "/var/jb/Same.dylib")
        let invalidPlugin = InventoryPlugin(identifier: "com.example.invalid", displayName: "Invalid",
            packageIdentifier: "com.example.invalid", ownership: .packageManager, packageKind: .dpkgPackage,
            components: [duplicateComponent, duplicateComponent], isVerified: true)
        let batchID = UUID().uuidString
        let batch = InventoryScanBatchCommit(scanIdentifier: batchID,
            applications: [replacement], applicationMetadata: .init(scanID: batchID + ":apps", source: "test-apps", isAuthoritative: true, isComplete: true),
            plugins: [invalidPlugin], pluginMetadata: .init(scanID: batchID + ":plugins", source: "test-plugins", isAuthoritative: true, isComplete: true),
            dpkgPackages: [], dpkgMetadata: .init(scanID: batchID + ":dpkg", source: "test-dpkg", isAuthoritative: true, isComplete: true))

        do {
            _ = try await repository.commitInventoryScanBatch(batch)
            XCTFail("Expected duplicate component constraint to abort staged scan batch")
        } catch { /* expected: staged clone is discarded */ }
        let afterFailure = try await repository.applications()
        XCTAssertEqual(afterFailure.map(\.bundleIdentifier), ["com.example.original"], "APP replacement must not leak from a failed cross-domain batch")
        let pluginsAfterFailure = try await repository.plugins()
        XCTAssertEqual(pluginsAfterFailure.map(\.identifier), ["com.example.original.plugin"], "Plugin replacement must not leak from a failed cross-domain batch")
        let dpkgAfterFailure = try await repository.dpkgPackages()
        XCTAssertEqual(dpkgAfterFailure.map(\.packageIdentifier), ["com.example.original"], "DPKG replacement must not leak from a failed cross-domain batch")
        let reopened = try SQLiteInventoryRepository(databaseURL: database)
        let reopenedApplications = try await reopened.applications()
        XCTAssertEqual(reopenedApplications.map(\.bundleIdentifier), ["com.example.original"])
    }

}
