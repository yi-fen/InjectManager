import XCTest
@testable import InjectManager

final class Build45ManagedPluginIdentityTests: XCTestCase {
    func testLegacyE6DeploymentPlanDecodesWithoutIdentitySnapshot() throws {
        let data = Data(#"{"jobID":{"rawValue":"legacy-job"},"packageIdentity":"im.managed.legacy","operations":[]}"#.utf8)
        let plan = try JSONDecoder().decode(E6DeploymentPlan.self, from: data)
        XCTAssertEqual(plan.jobID.rawValue, "legacy-job")
        XCTAssertEqual(plan.packageIdentity, "im.managed.legacy")
        XCTAssertTrue(plan.pluginIdentityDescriptors.isEmpty)
    }

    func testLegacyManifestDecodesWithoutIdentityDescriptors() throws {
        let data = Data(#"{"schemaVersion":1,"batchIdentifier":"batch","installJobIdentifier":"job","suggestedTargetBundleIdentifier":null,"files":[],"acceptedAt":0}"#.utf8)
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .secondsSince1970
        let inputManifest = try decoder.decode(E1InputBatchManifest.self, from: data)
        XCTAssertNil(inputManifest.repositorySourceProvenance)
        let legacyManagedData = Data(#"{"manifestIdentifier":"manifest-legacy","managedPackageIdentifier":"im.managed.legacy","inputFormat":"dylib","pluginIdentifiers":["plugin:legacy"],"associatedBundleIdentifiers":[],"components":[]}"#.utf8)
        let manifest = try JSONDecoder().decode(ManagedPackageManifest.self, from: legacyManagedData)
        XCTAssertEqual(manifest.pluginIdentifiers, ["plugin:legacy"])
        XCTAssertTrue(manifest.pluginIdentityDescriptors.isEmpty)
    }

    func testIdentitySnapshotDigestIsOrderIndependent() throws {
        let source = ManagedPluginSourceProvenance(kind: .localImport, originalFileName: "Demo.dylib")
        let a = ManagedPluginIdentityDescriptor(pluginIdentifier: "plugin:a", displayName: "A", source: source)
        let b = ManagedPluginIdentityDescriptor(pluginIdentifier: "plugin:b", displayName: "B", source: source)
        XCTAssertEqual(ManagedPluginIdentityDigest.sha256([a, b]), ManagedPluginIdentityDigest.sha256([b, a]))
        XCTAssertNil(ManagedPluginIdentityDigest.sha256([]))
    }
}
