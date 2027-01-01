import XCTest
import Foundation
@testable import InjectManager

final class Build10ManagementTests: XCTestCase {
    private func temp() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("im-build10-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true); return url
    }

    func testPluginGlobalAndApplicationOverridesPersistIndependently() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let db = root.appendingPathComponent("inventory.sqlite3")
        let repository = try SQLiteInventoryRepository(databaseURL: db)
        let plugin = InventoryPlugin(identifier: "dpkg:com.example.tweak", displayName: "Tweak", packageIdentifier: "com.example.tweak",
            ownership: .packageManager, packageKind: .dpkgPackage, components: [], isVerified: true)
        let app = InventoryApplication(bundleIdentifier: "com.example.target", displayName: "Target", bundlePath: "/Target.app", isSystemApplication: false, isVerified: true)
        try await repository.replacePlugins([plugin], metadata: .init(source: "test", isAuthoritative: true, isComplete: true))
        try await repository.replaceApplications([app], metadata: .init(source: "test", isAuthoritative: true, isComplete: true))
        try await repository.setPackageGlobalEnabled(false, pluginIdentifiers: [plugin.identifier])
        try await repository.setApplicationPluginEnabled(true, pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier)
        // A complete discovery refresh must not delete settings for a Plugin that remains present.
        try await repository.replacePlugins([plugin], metadata: .init(source: "complete-rescan", isAuthoritative: true, isComplete: true))
        var policy = try await repository.injectionPolicy()
        XCTAssertFalse(policy.effectiveEnabled(pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier), "APP-level allow must not bypass a disabled Package/global gate")
        try await repository.setPackageGlobalEnabled(true, pluginIdentifiers: [plugin.identifier])
        policy = try await repository.injectionPolicy()
        XCTAssertTrue(policy.effectiveEnabled(pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier))
        try await repository.setApplicationPluginEnabled(false, pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier)
        policy = try await repository.injectionPolicy()
        XCTAssertFalse(policy.effectiveEnabled(pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier))
        try await repository.setApplicationPluginEnabled(nil, pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier)
        let reopened = try SQLiteInventoryRepository(databaseURL: db)
        policy = try await reopened.injectionPolicy()
        XCTAssertTrue(policy.effectiveEnabled(pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier))
        XCTAssertNil(policy.appOverride(pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier))
    }

    func testPackageGlobalSwitchUpdatesAllPluginChildrenInOneTransaction() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let first = InventoryPlugin(identifier: "dpkg:com.example.bundle:first", displayName: "First",
            packageIdentifier: "com.example.bundle", ownership: .packageManager, packageKind: .dpkgPackage,
            components: [], isVerified: true)
        let second = InventoryPlugin(identifier: "dpkg:com.example.bundle:second", displayName: "Second",
            packageIdentifier: "com.example.bundle", ownership: .packageManager, packageKind: .dpkgPackage,
            components: [], isVerified: true)
        try await repository.replacePlugins([first, second], metadata: .init(source: "test", isAuthoritative: true, isComplete: true))
        try await repository.setApplicationPluginEnabled(false, pluginIdentifier: first.identifier, bundleIdentifier: "com.example.app")
        try await repository.setPackageGlobalEnabled(false, pluginIdentifiers: [first.identifier, second.identifier])
        let disabled = try await repository.injectionPolicy()
        XCTAssertFalse(disabled.globalEnabled(pluginIdentifier: first.identifier))
        XCTAssertFalse(disabled.globalEnabled(pluginIdentifier: second.identifier))
        XCTAssertFalse(disabled.effectiveEnabled(pluginIdentifier: first.identifier, bundleIdentifier: "com.example.app"))
        XCTAssertEqual(disabled.appOverride(pluginIdentifier: first.identifier, bundleIdentifier: "com.example.app"), false)
        let newlyDiscoveredChild = InventoryPlugin(identifier: "dpkg:com.example.bundle:third", displayName: "Third",
            packageIdentifier: "com.example.bundle", ownership: .packageManager, packageKind: .dpkgPackage,
            components: [], isVerified: true)
        try await repository.replacePlugins([first, second, newlyDiscoveredChild], metadata: .init(source: "rescan", isAuthoritative: true, isComplete: true))
        let afterNewChild = try await repository.injectionPolicy()
        XCTAssertFalse(afterNewChild.globalEnabled(pluginIdentifier: newlyDiscoveredChild.identifier), "A newly discovered Plugin must inherit its persisted Package global state")
        try await repository.setPackageGlobalEnabled(true, pluginIdentifiers: [first.identifier, second.identifier, newlyDiscoveredChild.identifier])
        let enabled = try await repository.injectionPolicy()
        XCTAssertTrue(enabled.globalEnabled(pluginIdentifier: first.identifier))
        XCTAssertTrue(enabled.globalEnabled(pluginIdentifier: second.identifier))
        XCTAssertFalse(enabled.effectiveEnabled(pluginIdentifier: first.identifier, bundleIdentifier: "com.example.app"), "APP-level disable remains independent when Package is enabled")
    }

    func testExtendedRelationsSurviveDiscoveryAndCannotShadowNative() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let plugin = InventoryPlugin(identifier: "dpkg:com.example.tweak", displayName: "Tweak", packageIdentifier: "com.example.tweak",
            ownership: .packageManager, packageKind: .dpkgPackage, components: [], associatedBundleIdentifiers: ["com.example.native"], isVerified: true)
        try await repository.replacePlugins([plugin], metadata: .init(source: "first", isAuthoritative: true, isComplete: true))
        try await repository.replaceExtendedAssociations(["com.example.ext", "com.example.native"], pluginIdentifier: plugin.identifier)
        let freshScan = InventoryPlugin(identifier: plugin.identifier, displayName: plugin.displayName, packageIdentifier: plugin.packageIdentifier,
            ownership: .packageManager, packageKind: .dpkgPackage, components: [], associatedBundleIdentifiers: ["com.example.native"], isVerified: true)
        try await repository.replacePlugins([freshScan], metadata: .init(source: "rescan", isAuthoritative: true, isComplete: true))
        let loaded = try await repository.plugins().first
        XCTAssertEqual(loaded?.associatedBundleIdentifiers, ["com.example.native"])
        XCTAssertEqual(loaded?.extendedAssociatedBundleIdentifiers, ["com.example.ext"])
    }

    func testE1FileSelectionStagesInputAndCreatesPersistentJobWithSuggestedTarget() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intake = E1InputIntakeService(stagingRoot: root.appendingPathComponent("StagedInputs"), jobs: orchestrator)
        let dylib = root.appendingPathComponent("Sample.dylib")
        try Data([0xcf,0xfa,0xed,0xfe,0,0,0,0]).write(to: dylib)
        let result = try await intake.accept([dylib], suggestedTargetBundleIdentifier: "com.example.target")
        XCTAssertEqual(result.job.operation, .importPackage)
        XCTAssertEqual(result.job.state, .inputIdentified)
        XCTAssertEqual(result.manifest.suggestedTargetBundleIdentifier, "com.example.target")
        XCTAssertEqual(result.manifest.files.first?.kind, .dylib)
        XCTAssertTrue(FileManager.default.fileExists(atPath: result.stagedDirectory.appendingPathComponent("input-manifest.plist").path))
        let reopened = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let persistedJob = try await reopened.find(id: result.job.id)
        XCTAssertEqual(persistedJob?.state, .inputIdentified)
    }

    func testE1IntakeCanPersistInstallOperationForRemotePackageActions() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intake = E1InputIntakeService(stagingRoot: root.appendingPathComponent("StagedInputs"), jobs: orchestrator)
        let deb = root.appendingPathComponent("remote.deb")
        try Data("!<arch>\nmock-deb".utf8).write(to: deb)
        let result = try await intake.accept([deb], suggestedTargetBundleIdentifier: nil, operation: .install)
        XCTAssertEqual(result.job.operation, .install)
        let persisted = try await jobs.find(id: result.job.id)
        XCTAssertEqual(persisted?.operation, .install)
        XCTAssertEqual(persisted?.state, .inputIdentified)
    }

    func testUnknownPluginCannotBeManagedThroughApplicationService() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let plugin = InventoryPlugin(identifier: "loose:unknown", displayName: "Loose", ownership: .unknown, packageKind: .unknown, components: [], isVerified: false)
        try await repository.replacePlugins([plugin], metadata: .init(source: "test", isAuthoritative: true, isComplete: true))
        let service = InventoryManagementService(repository: repository)
        do {
            try await service.setPackageGlobalEnabled(false, pluginIdentifiers: [plugin.identifier])
            XCTFail("Unknown plugin must fail closed")
        } catch let error as InjectionConfigurationError {
            XCTAssertEqual(error, .unknownPluginNotManageable("Package 含有归属未知的 Plugin"))
        }
    }

}
