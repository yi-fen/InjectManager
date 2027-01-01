import XCTest
import Foundation
@testable import InjectManager

final class Build65StaticFilterPolicyTests: XCTestCase {
    private func temp() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("im-build65-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    func testPackageOffCompilesEmptyAllowlistWithoutAnyAppAssociation() throws {
        var policy = InventoryInjectionPolicy()
        policy.globalEnabledByPlugin["plugin.demo"] = false
        let auth = FilterRewriteAuthorization.documentedStaticFilter(frameworkIdentifier: "elleKit")
        let result = try CompatibilityConfigurationEngine().synthesize(.init(pluginIdentifier: "plugin.demo",
            nativeBundleIdentifiers: [], extendedBundleIdentifiers: [], installedApplicationBundleIdentifiers: [],
            policy: policy, hasOnlyBundlesPredicate: true, hasBundlesPredicate: true,
            rewriteAuthorization: auth))
        XCTAssertFalse(result.globalEnabled)
        XCTAssertTrue(result.enabledBundleIdentifiers.isEmpty)
    }

    func testStaticAuthorizationIsFrameworkScopedAndDoesNotClaimRuntimeHook() {
        XCTAssertTrue(FilterRewriteAuthorization.documentedStaticFilter(frameworkIdentifier: "elleKit").isAuthorizedForStaticRewrite)
        XCTAssertFalse(FilterRewriteAuthorization.documentedStaticFilter(frameworkIdentifier: "substitute").isAuthorizedForStaticRewrite)
        XCTAssertTrue(FilterRewriteAuthorization.documentedStaticFilter(frameworkIdentifier: "cydiaSubstrate").isAuthorizedForStaticRewrite)
        XCTAssertFalse(FilterRewriteAuthorization.documentedStaticFilter(frameworkIdentifier: "libhooker").isAuthorizedForStaticRewrite)
        XCTAssertFalse(FilterRewriteAuthorization.unavailable.isAuthorizedForStaticRewrite)
    }

    func testDisabledFilterRetainsOriginalBundlesAndCanBeRestoredAfterRestartScan() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("Demo.plist")
        let stagedOff = root.appendingPathComponent("off/Demo.plist")
        let stagedOn = root.appendingPathComponent("on/Demo.plist")
        let original = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.one", "com.example.two"]]], format: .xml, options: 0)
        try original.write(to: source)
        let adapter = PropertyListFilterConfigurationAdapter()
        let baseline = FilterPolicyBaseline(canonicalPath: source.path, originalFilterSHA256: SHA256Digest.hex(original), originalBundles: ["com.example.one", "com.example.two"])
        let first = try adapter.prepare(sourceURL: source, enabledBundleIdentifiers: [], outputURL: stagedOff, expectedSourceSHA256: SHA256Digest.hex(original), trustedBaseline: baseline)
        let offData = try Data(contentsOf: stagedOff)
        let offPlist = try XCTUnwrap(PropertyListSerialization.propertyList(from: offData, options: [], format: nil) as? [String: Any])
        XCTAssertEqual((offPlist["Filter"] as? [String: Any])?["Bundles"] as? [String], [])
        XCTAssertEqual((offPlist["InjectManagerFilterPolicy"] as? [String: Any])?["OriginalBundles"] as? [String], ["com.example.one", "com.example.two"])
        XCTAssertEqual((offPlist["InjectManagerFilterPolicy"] as? [String: Any])?["AppliedBundles"] as? [String], [])

        // Model E6 replacing the source Filter.plist, followed by a fresh app/inventory scan.
        try offData.write(to: source)
        let second = try adapter.prepare(sourceURL: source, enabledBundleIdentifiers: ["com.example.two"], outputURL: stagedOn, expectedSourceSHA256: first.outputSHA256, trustedBaseline: baseline)
        let onPlist = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: stagedOn), options: [], format: nil) as? [String: Any])
        XCTAssertEqual((onPlist["Filter"] as? [String: Any])?["Bundles"] as? [String], ["com.example.two"])
        XCTAssertEqual((onPlist["InjectManagerFilterPolicy"] as? [String: Any])?["OriginalBundles"] as? [String], ["com.example.one", "com.example.two"])
        XCTAssertEqual(second.sourceSHA256, first.outputSHA256)
    }

    func testCompilerNeverWidensOriginalNativeBundleAllowlist() throws {
        var policy = InventoryInjectionPolicy()
        policy.globalEnabledByPlugin["plugin.demo"] = true
        let result = try CompatibilityConfigurationEngine().synthesize(.init(pluginIdentifier: "plugin.demo",
            nativeBundleIdentifiers: ["com.example.allowed", "com.example.inventory-only"],
            extendedBundleIdentifiers: ["com.example.extended"],
            installedApplicationBundleIdentifiers: ["com.example.allowed", "com.example.inventory-only", "com.example.extended"],
            policy: policy, hasOnlyBundlesPredicate: true, hasBundlesPredicate: true,
            originalFilterBundleIdentifiers: ["com.example.allowed"],
            rewriteAuthorization: .documentedStaticFilter(frameworkIdentifier: "elleKit")))
        XCTAssertEqual(result.enabledBundleIdentifiers, ["com.example.allowed"])
    }

    func testInspectionRecoversOriginalAllowlistFromValidatedMarker() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("Demo.plist")
        let staged = root.appendingPathComponent("staged/Demo.plist")
        let original = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.one", "com.example.two"]]], format: .xml, options: 0)
        try original.write(to: source)
        let adapter = PropertyListFilterConfigurationAdapter()
        let baseline = FilterPolicyBaseline(canonicalPath: source.path, originalFilterSHA256: SHA256Digest.hex(original), originalBundles: ["com.example.one", "com.example.two"])
        _ = try adapter.prepare(sourceURL: source, enabledBundleIdentifiers: ["com.example.two"], outputURL: staged, expectedSourceSHA256: SHA256Digest.hex(original), trustedBaseline: baseline)
        try Data(contentsOf: staged).write(to: source)
        let inspection = try adapter.inspect(sourceURL: source, trustedBaseline: baseline)
        XCTAssertEqual(Set(inspection.originalFilterBundleIdentifiers), Set(["com.example.one", "com.example.two"]))
    }

    func testExternalFilterEditInvalidatesInjectManagerMarker() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("Demo.plist")
        let staged = root.appendingPathComponent("staged/Demo.plist")
        let original = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.one"]]], format: .xml, options: 0)
        try original.write(to: source)
        let adapter = PropertyListFilterConfigurationAdapter()
        let baseline = FilterPolicyBaseline(canonicalPath: source.path, originalFilterSHA256: SHA256Digest.hex(original), originalBundles: ["com.example.one"])
        let first = try adapter.prepare(sourceURL: source, enabledBundleIdentifiers: [], outputURL: staged, expectedSourceSHA256: nil, trustedBaseline: baseline)
        var output = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: staged), options: [], format: nil) as? [String: Any])
        output["Filter"] = ["Bundles": ["com.external.changed"]]
        try PropertyListSerialization.data(fromPropertyList: output, format: .xml, options: 0).write(to: source)
        XCTAssertThrowsError(try adapter.prepare(sourceURL: source, enabledBundleIdentifiers: ["com.example.one"], outputURL: root.appendingPathComponent("next.plist"), expectedSourceSHA256: nil, trustedBaseline: baseline))
        XCTAssertNotEqual(first.outputSHA256, SHA256Digest.hex(try Data(contentsOf: source)))
    }

    func testMarkerCannotForgeOriginalAllowlistWithoutIndependentBaseline() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("Demo.plist")
        let staged = root.appendingPathComponent("staged/Demo.plist")
        let original = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.allowed"]]], format: .xml, options: 0)
        try original.write(to: source)
        let baseline = FilterPolicyBaseline(canonicalPath: source.path, originalFilterSHA256: SHA256Digest.hex(original), originalBundles: ["com.example.allowed"])
        let adapter = PropertyListFilterConfigurationAdapter()
        _ = try adapter.prepare(sourceURL: source, enabledBundleIdentifiers: [], outputURL: staged, expectedSourceSHA256: SHA256Digest.hex(original), trustedBaseline: baseline)
        var forged = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: staged), options: [], format: nil) as? [String: Any])
        var marker = try XCTUnwrap(forged["InjectManagerFilterPolicy"] as? [String: Any])
        marker["OriginalBundles"] = ["com.example.allowed", "com.example.forbidden"]
        forged["InjectManagerFilterPolicy"] = marker
        forged["Filter"] = ["Bundles": [String]()]
        try PropertyListSerialization.data(fromPropertyList: forged, format: .xml, options: 0).write(to: source)
        XCTAssertThrowsError(try adapter.inspect(sourceURL: source, trustedBaseline: baseline))
        XCTAssertThrowsError(try adapter.inspect(sourceURL: source, trustedBaseline: nil))
    }

    func testBaselineMarkerRemovalIsRejected() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("Demo.plist")
        let staged = root.appendingPathComponent("staged/Demo.plist")
        let original = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.allowed"]]], format: .xml, options: 0)
        try original.write(to: source)
        let baseline = FilterPolicyBaseline(canonicalPath: source.path, originalFilterSHA256: SHA256Digest.hex(original), originalBundles: ["com.example.allowed"])
        let adapter = PropertyListFilterConfigurationAdapter()
        _ = try adapter.prepare(sourceURL: source, enabledBundleIdentifiers: [], outputURL: staged, expectedSourceSHA256: SHA256Digest.hex(original), trustedBaseline: baseline)
        try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": [String]()]], format: .xml, options: 0).write(to: source)
        XCTAssertThrowsError(try adapter.inspect(sourceURL: source, trustedBaseline: baseline))
    }


    func testE8FilterBaselineAndPendingDeploymentAreDurable() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let baseline = FilterPolicyBaseline(canonicalPath: root.appendingPathComponent("Demo.plist").path,
            originalFilterSHA256: String(repeating: "a", count: 64), originalBundles: ["com.example.native"])
        let first = try await repository.saveFilterPolicyBaselineIfAbsent(baseline)
        let conflicting = FilterPolicyBaseline(canonicalPath: baseline.canonicalPath,
            originalFilterSHA256: String(repeating: "b", count: 64), originalBundles: ["com.example.forbidden"])
        let second = try await repository.saveFilterPolicyBaselineIfAbsent(conflicting)
        XCTAssertEqual(second, first, "E8 baseline must be immutable after first capture")

        try await repository.markFilterPolicyPending(pluginIdentifiers: ["plugin.demo"], generation: "g1")
        let pendingBeforeFailure = try await repository.pendingFilterPolicyPluginIdentifiers()
        XCTAssertEqual(pendingBeforeFailure, ["plugin.demo"])
        try await repository.recordFilterPolicyFailure(pluginIdentifiers: ["plugin.demo"], generation: "g1", message: "simulated E6 failure")
        let pendingAfterFailure = try await repository.pendingFilterPolicyPluginIdentifiers()
        XCTAssertEqual(pendingAfterFailure, ["plugin.demo"])
        try await repository.markFilterPolicyApplied(pluginIdentifiers: ["plugin.demo"], generation: "g1", receipt: Data("receipt".utf8))
        let pendingAfterApply = try await repository.pendingFilterPolicyPluginIdentifiers()
        XCTAssertTrue(pendingAfterApply.isEmpty)
    }


    func testE8BaselineRestoresNativeRelationsAfterActiveFilterIsEmpty() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let filterPath = root.appendingPathComponent("Filter.plist").path
        let baseline = FilterPolicyBaseline(canonicalPath: filterPath,
            originalFilterSHA256: String(repeating: "c", count: 64), originalBundles: ["com.example.native"])
        _ = try await repository.saveFilterPolicyBaselineIfAbsent(baseline)
        let plugin = InventoryPlugin(identifier: "plugin.baseline", displayName: "Baseline",
            packageIdentifier: "com.example.baseline", ownership: .packageManager, packageKind: .dpkgPackage,
            components: [.init(name: "Filter.plist", kind: "Filter Plist", path: filterPath)],
            associatedBundleIdentifiers: [], isVerified: true)
        try await repository.replacePlugins([plugin], metadata: .init(source: "test", isAuthoritative: true, isComplete: true))
        let loaded = try await repository.plugins()
        XCTAssertEqual(loaded.first?.associatedBundleIdentifiers, ["com.example.native"])
    }

}
