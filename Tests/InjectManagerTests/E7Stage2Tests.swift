import XCTest
@testable import InjectManager

final class E7Stage2Tests: XCTestCase {
    func testPackageVersionIsNotPromotedToBinaryOrRuntimeVersion() {
        let snapshot = InjectionFrameworkSnapshot(framework: .elleKit, packageIdentifier: "ellekit",
            version: "1.1.0", installationState: .installed)
        let result = FrameworkVersionAssessmentPolicy().assess(snapshot)
        XCTAssertEqual(result.trust, .packageMetadataOnly)
        XCTAssertEqual(result.packageIdentifier, "ellekit")
        XCTAssertNil(result.binaryVersion)
        XCTAssertNil(result.runtimeVersion)
        XCTAssertFalse(result.permitsAutomaticFilterRewrite)
        XCTAssertEqual(result.schemaScope, .documentationUnpinned)
    }

    func testUnknownFrameworkCannotReceiveVersionCompatibilityAssessment() {
        let result = FrameworkVersionAssessmentPolicy().assess(.init())
        XCTAssertEqual(result.trust, .unavailable)
        XCTAssertFalse(result.blockers.isEmpty)
    }

    func testRootHideAdaptationDoesNotClaimDeviceCompatibilityFromObservedPaths() {
        let environment = DeviceEnvironmentSnapshot(environment: .rootHide,
            jailbreakRoot: "/private/preboot/boot/jbroot-abc", rootSource: "rootHide runtime API",
            osVersion: "iOS 17.0", architecture: "arm64e", evidence: [])
        let framework = InjectionFrameworkSnapshot(framework: .elleKit, packageIdentifier: "ellekit",
            version: "1.0.0", installationState: .installed)
        let paths = InjectionPathSnapshot(records: [.init(framework: .elleKit,
            role: .primaryInjectionDirectory, path: "/private/preboot/boot/jbroot-abc/usr/lib/TweakInject",
            exists: true, confidence: .verified, source: "test")])
        let platform = PlatformEnvironmentIdentity(platform: "iOS", operatingSystemVersion: "iOS 17.0",
            architecture: "arm64e", osMajorVersion: 17, osMinorVersion: 0, osPatchVersion: 0, buildVersion: "21A000")
        let result = EnvironmentAdaptationRegistry().profile(environment: environment, framework: framework,
            paths: paths, platform: platform)
        XCTAssertEqual(result.bootstrapFamily, .rootHide)
        XCTAssertEqual(result.packageManager, .unknown)
        XCTAssertEqual(result.pathCompatibility, .observed)
        XCTAssertEqual(result.platformCompatibility, .unverified)
        XCTAssertEqual(result.frameworkCompatibility, .documentedBaseline)
    }

    func testReadOnlyDeploymentProbeBlocksSymlinkAndNeverClaimsElevatedWrite() async {
        let paths = InjectionPathSnapshot(records: [
            .init(framework: .elleKit, role: .primaryInjectionDirectory, path: "/safe/TweakInject",
                 exists: true, confidence: .verified, source: "test"),
            .init(framework: .elleKit, role: .filterPlistDirectory, path: "/alias/Filters",
                 exists: true, isSymbolicLink: true, resolvedDestination: "/real/Filters",
                 confidence: .aliasOnly, source: "test")
        ])
        let probe = ReadOnlyDeploymentCapabilityProbe(isDirectory: { $0 == "/safe/TweakInject" },
            isSymlink: { $0 == "/alias/Filters" }, isWritable: { _ in false })
        let result = await probe.assess(paths: paths)

        XCTAssertEqual(result.elevatedWriteCapability, .unknown)
        XCTAssertEqual(result.paths.first(where: { $0.path == "/safe/TweakInject" })?.assessment, .candidate)
        XCTAssertEqual(result.paths.first(where: { $0.path == "/alias/Filters" })?.assessment, .blocked)
        XCTAssertEqual(result.paths.first(where: { $0.path == "/safe/TweakInject" })?.currentProcessWritable, false)
    }

    func testPlatformProbeReturnsStructuredOSVersionAndArchitecture() {
        let identity = PlatformEnvironmentProbe().identifyPlatform()
        XCTAssertNotNil(identity.osMajorVersion)
        XCTAssertFalse(identity.architecture.isEmpty)
    }
}

private struct Stage2StubEnvironmentDetector: DeviceEnvironmentDetecting {
    let value: DeviceEnvironmentSnapshot
    func detect() async -> DeviceEnvironmentSnapshot { value }
}
private struct Stage2StubFrameworkDetector: InjectionFrameworkDetecting {
    let value: InjectionFrameworkSnapshot
    func detect(in environment: DeviceEnvironmentSnapshot) async -> InjectionFrameworkSnapshot { value }
}
private struct Stage2StubPathDetector: InjectionPathDetecting {
    let value: InjectionPathSnapshot
    func detectPaths(in environment: DeviceEnvironmentSnapshot, framework: InjectionFrameworkSnapshot) async -> InjectionPathSnapshot { value }
}
private struct Stage2StubPlatformIdentity: PlatformEnvironmentIdentifying {
    func identifyPlatform() -> PlatformEnvironmentIdentity {
        .init(platform: "iOS", operatingSystemVersion: "iOS 17.0", architecture: "arm64e", osMajorVersion: 17)
    }
}

extension E7Stage2Tests {
    func testEnvironmentProfileServiceComposesStageTwoEvidence() async {
        let environment = DeviceEnvironmentSnapshot(environment: .rootless, jailbreakRoot: "/var/jb",
            rootSource: "libroot_get_jbroot_prefix", osVersion: "iOS 17.0", architecture: "arm64", evidence: [
                .init(identifier: "rootless.dpkg", observedValue: "present", source: "/var/jb", strength: .supporting)
            ])
        let framework = InjectionFrameworkSnapshot(framework: .elleKit, packageIdentifier: "ellekit", version: "1.0.0",
            installationState: .installed, capabilities: .init(filterPlists: .unknown))
        let paths = InjectionPathSnapshot(records: [.init(framework: .elleKit, role: .primaryInjectionDirectory,
            path: "/var/jb/usr/lib/TweakInject", exists: true, confidence: .verified, source: "fixture")])
        let service = EnvironmentProfileService(environmentDetector: Stage2StubEnvironmentDetector(value: environment),
            frameworkDetector: Stage2StubFrameworkDetector(value: framework),
            pathDetector: Stage2StubPathDetector(value: paths), platformIdentityProvider: Stage2StubPlatformIdentity(),
            deploymentCapabilityDetector: ReadOnlyDeploymentCapabilityProbe(isDirectory: { $0 == "/var/jb/usr/lib/TweakInject" },
                isSymlink: { _ in false }, isWritable: { _ in false }))
        let profile = await service.profile()
        XCTAssertEqual(profile.adaptation.bootstrapFamily, .procursusRootless)
        XCTAssertEqual(profile.adaptation.packageManager, .dpkg)
        XCTAssertEqual(profile.frameworkVersionAssessment.trust, .packageMetadataOnly)
        XCTAssertEqual(profile.deploymentCapabilities.elevatedWriteCapability, .unknown)

        XCTAssertEqual(profile.gate.deploymentPreflight, .candidate)
    }
}
