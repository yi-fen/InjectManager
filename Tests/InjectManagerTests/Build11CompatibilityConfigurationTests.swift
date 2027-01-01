import XCTest
import Foundation
@testable import InjectManager

private struct Build11TestAttestationVerifier: E7DeviceAttestationVerifying {
    func verify(_ record: E7FilterSchemaVerificationRecord) -> Bool { record.attestationSignature == "test-signature" }
}

final class Build11CompatibilityConfigurationTests: XCTestCase {
    private func temp() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("im-build11-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private var verifiedAuthorization: FilterRewriteAuthorization {
        let record = E7FilterSchemaVerificationRecord(recordIdentifier: "synthetic-test-record",
            deviceIdentifier: "synthetic-test-device", frameworkIdentifier: "elleKit",
            frameworkVersion: "1.2.3", observedRuntimeVersion: "1.2.3",
            schemaIdentifier: "test.bundle-only.v1", frameworkBinarySHA256: String(repeating: "a", count: 64),
            fixtureSHA256: String(repeating: "b", count: 64), attestationKeyIdentifier: "test-key",
            attestationSignature: "test-signature", passed: true)
        let snapshot = InjectionFrameworkSnapshot(framework: .elleKit, version: "1.2.3",
            installationState: .installed, runtimeState: .runtimeVerified)
        return FilterSchemaDeviceVerificationPolicy(attestationVerifier: Build11TestAttestationVerifier()).authorization(
            record: record, detectedFramework: snapshot, expectedSchemaIdentifier: "test.bundle-only.v1")
    }

    func testPolicySynthesisKeepsPackageGlobalSwitchAsMasterGate() throws {
        var policy = InventoryInjectionPolicy()
        policy.globalEnabledByPlugin["plugin.demo"] = false
        policy.appOverrides[InventoryInjectionPolicy.key(pluginIdentifier: "plugin.demo", bundleIdentifier: "com.example.allowed")] = true
        let engine = CompatibilityConfigurationEngine()
        let result = try engine.synthesize(.init(pluginIdentifier: "plugin.demo",
            nativeBundleIdentifiers: ["com.example.allowed"],
            extendedBundleIdentifiers: ["com.example.denied"],
            installedApplicationBundleIdentifiers: ["com.example.allowed", "com.example.denied"],
            policy: policy, hasOnlyBundlesPredicate: true, hasBundlesPredicate: true,
            originalFilterBundleIdentifiers: ["com.example.allowed"], rewriteAuthorization: verifiedAuthorization))
        XCTAssertEqual(result.enabledBundleIdentifiers, [])
        XCTAssertEqual(result.excludedBundleIdentifiers, ["com.example.allowed"])
        XCTAssertFalse(result.globalEnabled)
    }

    func testDefaultUnverifiedSchemaAuthorizationFailsClosed() throws {
        let engine = CompatibilityConfigurationEngine()
        XCTAssertThrowsError(try engine.synthesize(.init(pluginIdentifier: "plugin.demo",
            nativeBundleIdentifiers: ["com.example.app"], extendedBundleIdentifiers: [],
            installedApplicationBundleIdentifiers: ["com.example.app"], policy: .init(),
            hasOnlyBundlesPredicate: true, hasBundlesPredicate: true))) { error in
            guard case CompatibilityConfigurationError.filterRewriteNotAuthorized = error else {
                return XCTFail("Unexpected error: \(error)")
            }
        }
    }

    func testPlistAdapterPreservesUnrelatedTopLevelKeysAndReplacesOnlyBundles() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("Demo.plist")
        let output = root.appendingPathComponent("staged/Demo.plist")
        let original: [String: Any] = ["VendorMetadata": ["keep": true], "Filter": ["Bundles": ["com.example.allowed"]]]
        let data = try PropertyListSerialization.data(fromPropertyList: original, format: .xml, options: 0)
        try data.write(to: source)
        let adapter = PropertyListFilterConfigurationAdapter()
        let digests = try adapter.prepare(sourceURL: source, enabledBundleIdentifiers: ["com.example.allowed"], outputURL: output, expectedSourceSHA256: SHA256Digest.hex(data))
        let resultData = try Data(contentsOf: output)
        let result = try XCTUnwrap(PropertyListSerialization.propertyList(from: resultData, options: [], format: nil) as? [String: Any])
        XCTAssertEqual((result["Filter"] as? [String: Any])?["Bundles"] as? [String], ["com.example.allowed"])
        XCTAssertEqual((result["VendorMetadata"] as? [String: Bool])?["keep"], true)
        XCTAssertEqual(digests.sourceSHA256, SHA256Digest.hex(data))
        XCTAssertEqual(digests.outputSHA256, SHA256Digest.hex(resultData))
        XCTAssertEqual(try Data(contentsOf: source), data, "E5 must not mutate the original source")
    }

    func testFilterSourceRejectsFinalComponentSymlink() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let real = root.appendingPathComponent("real.plist")
        let link = root.appendingPathComponent("link.plist")
        let data = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example"]]], format: .xml, options: 0)
        try data.write(to: real)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: real)
        XCTAssertThrowsError(try PropertyListFilterConfigurationAdapter().inspect(sourceURL: link))
    }

    func testFilterSourceEnforcesBoundedDescriptorRead() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("oversized.plist")
        try Data(repeating: 0x20, count: 4 * 1024 * 1024 + 1).write(to: source)
        XCTAssertThrowsError(try PropertyListFilterConfigurationAdapter().inspect(sourceURL: source))
    }

    func testAdapterRejectsMixedFilterPredicatesWithoutChangingSource() throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("Mixed.plist")
        let output = root.appendingPathComponent("out/Mixed.plist")
        let data = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example"], "Classes": ["DemoController"]]], format: .xml, options: 0)
        try data.write(to: source)
        XCTAssertThrowsError(try PropertyListFilterConfigurationAdapter().prepare(sourceURL: source,
            enabledBundleIdentifiers: [], outputURL: output, expectedSourceSHA256: nil))
        XCTAssertEqual(try Data(contentsOf: source), data)
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
    }

    func testE5FailsClosedWhenE8SharedSnapshotIsMissing() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let preparation = CompatibilityConfigurationService(rewriteAuthorization: verifiedAuthorization)
        do {
            _ = try await preparation.prepare(pluginIdentifier: "plugin.demo",
                stagingDirectory: root.appendingPathComponent("staged"))
            XCTFail("E5 must not read E8 Repository directly when the shared snapshot is missing")
        } catch let error as CompatibilityConfigurationError {
            guard case .sourceChanged = error else { return XCTFail("Unexpected error: \(error)") }
        }
    }

    func testE5PreparationUsesPersistedPolicyAndProducesCompareAndSwapE6Operation() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("Demo.plist")
        let plist = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.native", "com.example.extended"]]], format: .xml, options: 0)
        try plist.write(to: source)
        let db = root.appendingPathComponent("inventory.sqlite3")
        let repository = try SQLiteInventoryRepository(databaseURL: db)
        let plugin = InventoryPlugin(identifier: "plugin.demo", displayName: "Demo", packageIdentifier: "com.example.demo",
            ownership: .packageManager, packageKind: .dpkgPackage,
            components: [.init(name: "Demo.plist", kind: "Filter Plist", path: source.path)],
            associatedBundleIdentifiers: ["com.example.native"], isVerified: true)
        let apps = [
            InventoryApplication(bundleIdentifier: "com.example.native", displayName: "Native", bundlePath: "/Native.app", isSystemApplication: false, isVerified: true),
            InventoryApplication(bundleIdentifier: "com.example.extended", displayName: "Extended", bundlePath: "/Extended.app", isSystemApplication: false, isVerified: true)
        ]
        try await repository.replacePlugins([plugin], metadata: .init(source: "test", isAuthoritative: true, isComplete: true))
        try await repository.replaceApplications(apps, metadata: .init(source: "test", isAuthoritative: true, isComplete: true))
        try await repository.replaceExtendedAssociations(["com.example.extended"], pluginIdentifier: plugin.identifier)
        try await repository.setPackageGlobalEnabled(false, pluginIdentifiers: [plugin.identifier])
        try await repository.setApplicationPluginEnabled(true, pluginIdentifier: plugin.identifier, bundleIdentifier: "com.example.native")

        let sharedStore = try SQLiteSharedBusinessDataStore(databaseURL: root.appendingPathComponent("shared.sqlite3"))
        let e8Adapter = BusinessDataRepositoryPublisherAdapter(owner: .e8Inventory,
            publisher: BusinessDataDomainPublisher(owner: .e8Inventory, store: sharedStore))
        try await E8InventoryRepositoryPublisher(adapter: e8Adapter).publishCommittedSnapshot(
            applications: try await repository.applications(), plugins: try await repository.plugins(),
            dpkgPackages: try await repository.dpkgPackages(), policy: try await repository.injectionPolicy(),
            scanID: "build11-e5-shared-snapshot", revision: 1)
        let e5Reader = BusinessDataDomainReader(requester: .e5CompatibilityConfiguration,
            access: SharedBusinessDataAccessService(store: sharedStore))
        let preparation = CompatibilityConfigurationService(
            rewriteAuthorization: verifiedAuthorization, sharedInventoryReader: e5Reader,
            e8FilterPolicyService: E8FilterPolicyService(persistence: repository, publisher: e8Adapter))
        let fakeWriter = RecordingE6Writer()
        let coordinator = CompatibilityConfigurationDeploymentCoordinator(preparation: preparation,
            deployment: E6PackageDeploymentService(writer: fakeWriter))
        let (report, receipt) = try await coordinator.prepareAndDeploy(pluginIdentifier: plugin.identifier,
            stagingDirectory: root.appendingPathComponent("staged"))
        XCTAssertEqual(report.prepared.count, 1)
        XCTAssertEqual(report.prepared[0].enabledBundleIdentifiers, [])
        XCTAssertEqual(receipt.completedOperationCount, 1)
        let pendingPluginIdentifiers = try await preparation.pendingDeploymentPluginIdentifiers()
        XCTAssertEqual(pendingPluginIdentifiers, [])
        let baselineRows = try await sharedStore.read(SharedBusinessDataQuery(requester: .e5CompatibilityConfiguration,
            owner: .e8Inventory, kind: .inventoryFilterPolicyBaseline, entityID: source.standardizedFileURL.path))
        XCTAssertEqual(baselineRows.count, 1)
        XCTAssertEqual(try JSONDecoder.businessDataDecoder.decode(FilterPolicyBaseline.self,
            from: try XCTUnwrap(baselineRows.first).payload).canonicalPath, source.standardizedFileURL.path)
        let captured = await fakeWriter.lastPlan()
        let operation = try XCTUnwrap(captured?.operations.first)
        XCTAssertEqual(operation.operationKind, .replaceExisting)
        XCTAssertEqual(operation.destinationPath, source.path)
        XCTAssertEqual(operation.destinationKind, .absoluteVerified)
        XCTAssertEqual(operation.expectedCurrentSHA256, SHA256Digest.hex(plist))
        XCTAssertEqual(operation.expectedSHA256, report.prepared[0].outputSHA256)
    }
}

private actor RecordingE6Writer: E6SystemWritePort {
    private var plan: E6DeploymentPlan?
    func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        self.plan = plan
        return .init(transactionID: "test-transaction", completedOperationCount: plan.operations.count)
    }
    func lastPlan() -> E6DeploymentPlan? { plan }
}
