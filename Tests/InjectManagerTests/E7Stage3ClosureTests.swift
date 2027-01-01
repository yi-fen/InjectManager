import XCTest
@testable import InjectManager

final class E7Stage3ClosureTests: XCTestCase {
    func testConflictingEnvironmentCannotPassAnyEnvironmentGate() {
        let environment = DeviceEnvironmentSnapshot(
            environment: .unknown,
            jailbreakRoot: "/var/jb",
            rootSource: "conflicting evidence",
            osVersion: "iOS 17.0",
            architecture: "arm64e",
            evidence: [.init(identifier: "environment.conflict", observedValue: "multiple families", source: "test", strength: .conflicting)],
            hasConflict: true
        )
        let framework = InjectionFrameworkSnapshot(
            framework: .elleKit,
            installationState: .installed,
            capabilities: .init(filterPlists: .supported)
        )
        let paths = InjectionPathSnapshot(records: [
            .init(framework: .elleKit, role: .primaryInjectionDirectory,
                  path: "/var/jb/usr/lib/TweakInject", exists: true,
                  confidence: .verified, source: "test")
        ])

        let result = EnvironmentGatePolicy().evaluate(environment: environment, framework: framework, paths: paths)
        XCTAssertEqual(result.analysis, .blocked)
        XCTAssertEqual(result.filterConfiguration, .blocked)
        XCTAssertEqual(result.deploymentPreflight, .blocked)

    }

    func testWritableCandidateNeverMeansElevatedWriteCapability() async {
        let paths = InjectionPathSnapshot(records: [
            .init(framework: .elleKit, role: .primaryInjectionDirectory,
                  path: "/fixture/TweakInject", exists: true,
                  confidence: .verified, source: "fixture")
        ])
        let probe = ReadOnlyDeploymentCapabilityProbe(
            isDirectory: { $0 == "/fixture/TweakInject" },
            isSymlink: { _ in false },
            isWritable: { _ in true }
        )

        let profile = await probe.assess(paths: paths)
        XCTAssertEqual(profile.paths.first?.assessment, .candidate)
        XCTAssertEqual(profile.paths.first?.currentProcessWritable, true)
        XCTAssertEqual(profile.elevatedWriteCapability, .unknown)

    }

    func testOnlyDocumentedBundlesOnlyFrameworkProfilesAuthorizeStaticRewrite() {
        let registry = FrameworkFilterCapabilityRegistry()
        for framework in InjectionFrameworkKind.allCases {
            let profile = registry.profile(for: framework, observedFilterCapability: .supported)
            let expected = framework == .elleKit || framework == .cydiaSubstrate
            XCTAssertEqual(profile.mayRewriteExistingFilter, expected, "Unexpected static rewrite profile for \(framework)")
        }
    }

    func testUnknownEnvironmentDoesNotProduceAdaptationCompatibilityClaims() {
        let environment = DeviceEnvironmentSnapshot.unavailable
        let framework = InjectionFrameworkSnapshot.unavailable
        let platform = PlatformEnvironmentIdentity(
            platform: "iOS", operatingSystemVersion: "iOS 17.0", architecture: "arm64e"
        )
        let result = EnvironmentAdaptationRegistry().profile(
            environment: environment,
            framework: framework,
            paths: .unavailable,
            platform: platform
        )

        XCTAssertEqual(result.bootstrapFamily, .unknown)
        XCTAssertEqual(result.packageManager, .unknown)
        XCTAssertEqual(result.platformCompatibility, .unverified)
        XCTAssertEqual(result.pathCompatibility, .unverified)
        XCTAssertEqual(result.frameworkCompatibility, .unverified)
    }
}
