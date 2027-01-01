import XCTest
@testable import InjectManager

private struct Build122ApplicationScanner: ApplicationInventoryScanning {
    func scan() async throws -> ApplicationInventoryScan {
        let app = InventoryApplication(bundleIdentifier: "com.build122.target", displayName: "Target",
            bundlePath: "/Applications/Target.app", isSystemApplication: false, isVerified: true)
        return .init(applications: [app], metadata: .init(source: "build122-apps", isAuthoritative: true, isComplete: true))
    }
}
private struct Build122PluginScanner: PluginInventoryScanning {
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> PluginInventoryScan {
        return .init(plugins: [], metadata: .init(source: "build122-plugins", isAuthoritative: true, isComplete: true))
    }
}
private struct Build122DPKGScanner: DPKGPackageInventoryScanning {
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> DPKGPackageInventoryScan {
        return .init(packages: [], metadata: .init(source: "build122-dpkg", isAuthoritative: true, isComplete: true))
    }
}
private struct Build122EnvironmentDetector: DeviceEnvironmentDetecting {
    func detect() async -> DeviceEnvironmentSnapshot {
        .init(environment: .rootful, jailbreakRoot: "/", osVersion: "18.0", architecture: "arm64", evidence: [])
    }
}

private actor Build122SnapshotCallbackRecorder {
    private var calls = 0
    private var sawCommittedSnapshot = false

    func record(repository: SQLiteInventoryRepository) async throws {
        let completeness = try await repository.inventorySnapshotCompleteness()
        calls += 1
        sawCommittedSnapshot = completeness == InventorySnapshotCompleteness(isAuthoritative: true, isComplete: true)
    }

    func snapshot() -> (Int, Bool) { (calls, sawCommittedSnapshot) }
}

final class Build122E9PostInventoryAssociationTests: XCTestCase {
    func testE9RefreshHookRunsAfterAuthoritativeCompleteE8Commit() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let recorder = Build122SnapshotCallbackRecorder()
        let callback: @Sendable () async throws -> Void = {
            try await recorder.record(repository: repository)
        }
        let service = InventoryManagementService(repository: repository,
            applicationScanner: Build122ApplicationScanner(), pluginScanner: Build122PluginScanner(),
            dpkgPackageScanner: Build122DPKGScanner(), environmentDetector: Build122EnvironmentDetector(),
            afterCommittedSnapshot: callback)

        let report = try await service.scanInventory()
        let result = await recorder.snapshot()
        XCTAssertTrue(report.isAuthoritative)
        XCTAssertTrue(report.isComplete)
        XCTAssertEqual(result.0, 1)
        XCTAssertTrue(result.1, "E9 must only run after E8's complete authoritative snapshot has committed")
    }
}
