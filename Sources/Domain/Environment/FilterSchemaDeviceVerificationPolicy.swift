import Foundation

/// E7 turns a target-device test record into narrowly scoped rewrite permission.
/// No documentation-only or package-metadata-only profile is sufficient.
public protocol E7DeviceAttestationVerifying: Sendable {
    func verify(_ record: E7FilterSchemaVerificationRecord) -> Bool
}

/// Production default rejects all unsigned/untrusted evidence until a target-device
/// public-key verifier is configured by the platform integration.
public struct RejectingE7DeviceAttestationVerifier: E7DeviceAttestationVerifying {
    public init() {}
    public func verify(_ record: E7FilterSchemaVerificationRecord) -> Bool { false }
}

public struct FilterSchemaDeviceVerificationPolicy: Sendable {
    private let attestationVerifier: any E7DeviceAttestationVerifying
    public init(attestationVerifier: any E7DeviceAttestationVerifying = RejectingE7DeviceAttestationVerifier()) {
        self.attestationVerifier = attestationVerifier
    }

    public func authorization(record: E7FilterSchemaVerificationRecord?,
                              detectedFramework: InjectionFrameworkSnapshot,
                              expectedSchemaIdentifier: String) -> FilterRewriteAuthorization {
        guard let record,
              detectedFramework.installationState == .installed,
              detectedFramework.runtimeState == .runtimeVerified,
              detectedFramework.framework.rawValue == record.frameworkIdentifier,
              detectedFramework.version == record.frameworkVersion,
              record.observedRuntimeVersion == record.frameworkVersion,
              record.schemaIdentifier == expectedSchemaIdentifier,
              record.passed, attestationVerifier.verify(record),
              record.deviceIdentifier.isEmpty == false,
              isSHA256(record.frameworkBinarySHA256), isSHA256(record.fixtureSHA256) else {
            return .unavailable
        }
        return .init(frameworkIdentifier: record.frameworkIdentifier,
                     frameworkVersion: record.frameworkVersion,
                     schemaIdentifier: record.schemaIdentifier,
                     deviceVerified: true, mayRewriteExistingFilter: true,
                     verificationRecord: record)
    }

    private func isSHA256(_ value: String) -> Bool {
        value.count == 64 && value.allSatisfy { $0.isHexDigit }
    }
}
