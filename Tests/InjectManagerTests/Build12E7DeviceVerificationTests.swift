import XCTest
@testable import InjectManager

private struct AcceptingTestAttestationVerifier: E7DeviceAttestationVerifying {
    func verify(_ record: E7FilterSchemaVerificationRecord) -> Bool { record.attestationSignature == "test-signature" }
}

final class Build12E7DeviceVerificationTests: XCTestCase {
    func testPackageMetadataOnlyFrameworkCannotAuthorizeFilterRewrite() {
        let snapshot = InjectionFrameworkSnapshot(framework: .elleKit, packageIdentifier: "ellekit", version: "1.2.3",
            installationState: .installed, runtimeState: .processLoadUnverified,
            capabilities: .init(filterPlists: .supported))
        let record = E7FilterSchemaVerificationRecord(recordIdentifier: "rec", deviceIdentifier: "device-1",
            frameworkIdentifier: "elleKit", frameworkVersion: "1.2.3", observedRuntimeVersion: "1.2.3",
            schemaIdentifier: "injectmanager.filter.elleKit.v1.1.2.3",
            frameworkBinarySHA256: String(repeating: "a", count: 64), fixtureSHA256: String(repeating: "b", count: 64), attestationKeyIdentifier: "test-key",
            attestationSignature: "test-signature", passed: true)
        let auth = FilterSchemaDeviceVerificationPolicy(attestationVerifier: AcceptingTestAttestationVerifier()).authorization(record: record, detectedFramework: snapshot,
            expectedSchemaIdentifier: record.schemaIdentifier)
        XCTAssertFalse(auth.hasValidDeviceAttestation)
    }

    func testRuntimeVerifiedMatchingDeviceRecordProducesNarrowAuthorization() {
        let schema = "injectmanager.filter.elleKit.v1.1.2.3"
        let snapshot = InjectionFrameworkSnapshot(framework: .elleKit, packageIdentifier: "ellekit", version: "1.2.3",
            installationState: .installed, runtimeState: .runtimeVerified,
            capabilities: .init(filterPlists: .supported))
        let record = E7FilterSchemaVerificationRecord(recordIdentifier: "rec", deviceIdentifier: "device-1",
            frameworkIdentifier: "elleKit", frameworkVersion: "1.2.3", observedRuntimeVersion: "1.2.3",
            schemaIdentifier: schema, frameworkBinarySHA256: String(repeating: "a", count: 64),
            fixtureSHA256: String(repeating: "b", count: 64), attestationKeyIdentifier: "test-key",
            attestationSignature: "test-signature", passed: true)
        let auth = FilterSchemaDeviceVerificationPolicy(attestationVerifier: AcceptingTestAttestationVerifier()).authorization(record: record, detectedFramework: snapshot,
            expectedSchemaIdentifier: schema)
        XCTAssertTrue(auth.hasValidDeviceAttestation)
        XCTAssertEqual(auth.frameworkIdentifier, "elleKit")
        XCTAssertEqual(auth.schemaIdentifier, schema)
    }

    func testDefaultVerifierRejectsSyntheticAttestation() {
        let schema = "schema.v1"
        let snapshot = InjectionFrameworkSnapshot(framework: .elleKit, version: "1.2.3",
            installationState: .installed, runtimeState: .runtimeVerified)
        let record = E7FilterSchemaVerificationRecord(recordIdentifier: "rec", deviceIdentifier: "device-1",
            frameworkIdentifier: "elleKit", frameworkVersion: "1.2.3", observedRuntimeVersion: "1.2.3",
            schemaIdentifier: schema, frameworkBinarySHA256: String(repeating: "a", count: 64),
            fixtureSHA256: String(repeating: "b", count: 64), attestationKeyIdentifier: "not-trusted",
            attestationSignature: "fake", passed: true)
        XCTAssertFalse(FilterSchemaDeviceVerificationPolicy().authorization(record: record,
            detectedFramework: snapshot, expectedSchemaIdentifier: schema).hasValidDeviceAttestation)
    }

    func testFailedOrWrongVersionDeviceRecordFailsClosed() {
        let schema = "schema.v1"
        let snapshot = InjectionFrameworkSnapshot(framework: .elleKit, version: "1.2.4",
            installationState: .installed, runtimeState: .runtimeVerified)
        let record = E7FilterSchemaVerificationRecord(recordIdentifier: "rec", deviceIdentifier: "device-1",
            frameworkIdentifier: "elleKit", frameworkVersion: "1.2.3", observedRuntimeVersion: "1.2.3",
            schemaIdentifier: schema, frameworkBinarySHA256: String(repeating: "a", count: 64),
            fixtureSHA256: String(repeating: "b", count: 64), attestationKeyIdentifier: "test-key",
            attestationSignature: "test-signature", passed: false)
        XCTAssertFalse(FilterSchemaDeviceVerificationPolicy(attestationVerifier: AcceptingTestAttestationVerifier()).authorization(record: record,
            detectedFramework: snapshot, expectedSchemaIdentifier: schema).hasValidDeviceAttestation)
    }
}
