import XCTest
@testable import InjectManager

final class E7EnvironmentTests: XCTestCase {
    func testRootHideRequiresBaseBinSignatureAndUsesProviderRoot() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("jbroot-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root.appendingPathComponent("basebin"), withIntermediateDirectories: true)
        try Data("version".utf8).write(to: root.appendingPathComponent("basebin/.version-roothide"))
        defer { try? FileManager.default.removeItem(at: root) }
        let detector = DeviceEnvironmentDetector(rootHideRootProvider: { root.path }, bootstrapRootProvider: { nil }, executableAdjacentRootProvider: { nil })
        let result = await detector.detect()
        XCTAssertEqual(result.environment, .rootHide)
        XCTAssertEqual(result.jailbreakRoot, root.path)
        XCTAssertFalse(result.hasConflict)
    }

    func testRootlessRequiresCoherentPackageAPTAndInjectionLayout() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("rootless-\(UUID().uuidString)")
        for suffix in ["usr/bin", "etc/apt", "usr/lib/TweakInject", "var/lib/dpkg"] {
            try FileManager.default.createDirectory(at: root.appendingPathComponent(suffix), withIntermediateDirectories: true)
        }
        try Data().write(to: root.appendingPathComponent("usr/bin/dpkg"))
        try Data().write(to: root.appendingPathComponent("var/lib/dpkg/status"))
        defer { try? FileManager.default.removeItem(at: root) }
        let detector = DeviceEnvironmentDetector(rootHideRootProvider: { nil }, bootstrapRootProvider: { root.path }, executableAdjacentRootProvider: { nil })
        let result = await detector.detect()
        XCTAssertEqual(result.environment, .rootless)
        XCTAssertEqual(result.jailbreakRoot, root.path)
    }

    func testSingleRootHideComponentDoesNotEstablishRootHide() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("partial-rh-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root.appendingPathComponent("basebin"), withIntermediateDirectories: true)
        try Data().write(to: root.appendingPathComponent("basebin/roothidehooks.dylib"))
        defer { try? FileManager.default.removeItem(at: root) }
        let detector = DeviceEnvironmentDetector(rootHideRootProvider: { root.path }, bootstrapRootProvider: { nil }, executableAdjacentRootProvider: { nil })
        let result = await detector.detect()
        XCTAssertEqual(result.environment, .unknown)
    }

    func testElleKitPrimaryBinaryAndLoaderAreRequiredAndAliasesDoNotCreateIdentity() async {
        let root = "/var/jb"
        let files = FakeFiles(regular: [root + "/usr/lib/libellekit.dylib", root + "/usr/libexec/ellekit/loader"],
                              directories: [root + "/usr/lib/TweakInject"],
                              symlinks: [root + "/usr/lib/libhooker.dylib": root + "/usr/lib/libellekit.dylib"])
        let result = await InjectionFrameworkDetectorService(files: files.access, rootHideRoot: { nil }, librootRoot: { nil }, adjacentRoot: { nil }).detect(in: rootlessEnvironment())
        XCTAssertEqual(result.framework, .elleKit)
        XCTAssertEqual(result.runtimeState, .loaderDetected)
        XCTAssertTrue(result.compatibilitySurfaces.contains(.substrateAPI))
        XCTAssertTrue(result.conflicts.isEmpty)
    }

    func testCompatibilityDirectoryAloneDoesNotProveSubstrate() async {
        let files = FakeFiles(directories: ["/var/jb/Library/MobileSubstrate/DynamicLibraries"])
        let result = await InjectionFrameworkDetectorService(files: files.access, rootHideRoot: { nil }, librootRoot: { nil }, adjacentRoot: { nil }).detect(in: rootlessEnvironment())
        XCTAssertEqual(result.framework, .unknown)
        XCTAssertEqual(result.installationState, .notDetected)
        XCTAssertTrue(result.compatibilitySurfaces.contains(.mobileSubstrateDirectory))
    }

    func testMultipleIndependentFrameworksFailClosed() async {
        let files = FakeFiles(regular: ["/var/jb/usr/lib/libellekit.dylib", "/var/jb/usr/lib/libhooker.dylib"],
                              directories: ["/var/jb/usr/lib/TweakInject"])
        let result = await InjectionFrameworkDetectorService(files: files.access, rootHideRoot: { nil }, librootRoot: { nil }, adjacentRoot: { nil }).detect(in: rootlessEnvironment())
        XCTAssertEqual(result.installationState, .conflicting)
        XCTAssertEqual(result.framework, .unknown)
    }

    func testSubstituteIdentityRequiresItsOwnPackageRecordAndBinary() async {
        let status = "Package: com.ex.substitute\nStatus: install ok installed\nVersion: 2.3.0\n"
        let files = FakeFiles(regular: ["/var/jb/usr/lib/libsubstitute.0.dylib"],
                              directories: ["/var/jb/Library/Substitute/DynamicLibraries"],
                              text: ["/var/jb/var/lib/dpkg/status": status])
        let result = await InjectionFrameworkDetectorService(files: files.access, rootHideRoot: { nil }, librootRoot: { nil }, adjacentRoot: { nil }).detect(in: rootlessEnvironment())
        XCTAssertEqual(result.framework, .substitute)
        XCTAssertEqual(result.version, "2.3.0")
    }

    func testLibhookerCompatibilityShimsDoNotCreateSecondFrameworkIdentity() async {
        let status = "Package: org.coolstar.libhooker\nStatus: install ok installed\nVersion: 1.6.9-1\n"
        let files = FakeFiles(regular: ["/var/jb/usr/lib/libhooker.dylib", "/var/jb/usr/lib/libsubstitute.dylib", "/var/jb/usr/lib/libsubstrate.dylib"],
                              text: ["/var/jb/var/lib/dpkg/status": status])
        let result = await InjectionFrameworkDetectorService(files: files.access, rootHideRoot: { nil }, librootRoot: { nil }, adjacentRoot: { nil }).detect(in: rootlessEnvironment())
        XCTAssertEqual(result.framework, .libhooker)
        XCTAssertEqual(result.installationState, .installed)
        XCTAssertTrue(result.compatibilitySurfaces.contains(.substrateAPI))
        XCTAssertFalse(result.conflicts.contains { $0.localizedCaseInsensitiveContains("substitute") })
    }

    func testCydiaSubstrateRequiresFrameworkMachOAndInstalledPackage() async {
        let status = "Package: mobilesubstrate\nStatus: hold ok installed\nVersion: 0.9.7100\n"
        let files = FakeFiles(regular: ["/var/jb/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"],
                              text: ["/var/jb/var/lib/dpkg/status": status])
        let result = await InjectionFrameworkDetectorService(files: files.access, rootHideRoot: { nil }, librootRoot: { nil }, adjacentRoot: { nil }).detect(in: rootlessEnvironment())
        XCTAssertEqual(result.framework, .cydiaSubstrate)
        XCTAssertEqual(result.packageIdentifier, "mobilesubstrate")
        XCTAssertEqual(result.version, "0.9.7100")
    }

    func testRootfulPathRecordsAreAbsoluteAndDoNotDoublePrefixRoot() async {
        let files = FakeFiles(regular: ["/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"],
                              directories: ["/Library/MobileSubstrate/DynamicLibraries"])
        let env = DeviceEnvironmentSnapshot(environment: .rootful, jailbreakRoot: "/", osVersion: "iOS", architecture: "arm64", evidence: [])
        let result = await InjectionPathDiscoveryService(files: files.access).detectPaths(in: env,
            framework: .init(framework: .cydiaSubstrate, installationState: .installed))
        XCTAssertTrue(result.records.contains { $0.path == "/Library/MobileSubstrate/DynamicLibraries" })
        XCTAssertFalse(result.records.contains { $0.path.hasPrefix("//") })
    }

    func testModernTweakInjectBundleAndDynamicLibraryLocationsAreObservedWithoutFrameworkGuess() async {
        let bundle = "/var/jb/Library/TweakInject/Tweaks/Bundles"
        let dylibs = "/var/jb/Library/TweakInject/Tweaks/DynamicLibraries"
        let files = FakeFiles(directories: [bundle, dylibs])
        let result = await InjectionPathDiscoveryService(files: files.access).detectPaths(in: rootlessEnvironment(),
            framework: .init(framework: .unknown, installationState: .notDetected))
        XCTAssertTrue(result.records.contains { $0.role == .bundleTweakDirectory && $0.path == bundle })
        XCTAssertTrue(result.records.contains { $0.role == .primaryInjectionDirectory && $0.path == dylibs })
        XCTAssertTrue(result.records.allSatisfy { $0.framework == .unknown })
    }

    func testSubstitutePathDiscoveryUsesSubstituteSpecificDirectory() async {
        let path = "/var/jb/Library/Substitute/DynamicLibraries"
        let files = FakeFiles(directories: [path])
        let result = await InjectionPathDiscoveryService(files: files.access).detectPaths(in: rootlessEnvironment(),
            framework: .init(framework: .substitute, installationState: .installed))
        XCTAssertTrue(result.records.contains { $0.role == .primaryInjectionDirectory && $0.path == path })
        XCTAssertTrue(result.records.contains { $0.role == .filterPlistDirectory && $0.path == path })
    }

    func testFilterCapabilityRegistryKeepsCompatibilityAssumptionsSeparateFromDocumentation() {
        let substitute = FrameworkFilterCapabilityRegistry().profile(for: .substitute)
        XCTAssertTrue(substitute.dimensions.filter { $0.capability == .compatibilityAssumed }.map(\.dimension).contains(.bundles))
        XCTAssertFalse(substitute.mayRewriteExistingFilter)
        let libhooker = FrameworkFilterCapabilityRegistry().profile(for: .libhooker)
        XCTAssertTrue(libhooker.dimensions.allSatisfy { $0.capability == .unknown })
        XCTAssertFalse(libhooker.mayRewriteExistingFilter)
    }

    func testNonMachOAtKnownFrameworkPathIsRejected() async {
        let files = FakeFiles(regular: ["/var/jb/usr/lib/libhooker.dylib"], machO: [])
        let result = await InjectionFrameworkDetectorService(files: files.access, rootHideRoot: { nil }, librootRoot: { nil }, adjacentRoot: { nil }).detect(in: rootlessEnvironment())
        XCTAssertEqual(result.installationState, .notDetected)
    }

    func testUnknownEnvironmentBlocksFrameworkProbe() async {
        let files = FakeFiles(regular: ["/var/jb/usr/lib/libellekit.dylib"])
        let result = await InjectionFrameworkDetectorService(files: files.access, rootHideRoot: { nil }, librootRoot: { nil }, adjacentRoot: { nil }).detect(in: .unavailable)
        XCTAssertEqual(result.installationState, .unknown)
        XCTAssertTrue(result.evidence.contains { $0.identifier == "framework.detection-blocked" })
    }

    func testPathDiscoveryDoesNotGuessUnknownFrameworkPlacement() async {
        let files = FakeFiles(directories: ["/var/jb/usr/lib/TweakInject"])
        let result = await InjectionPathDiscoveryService(files: files.access).detectPaths(in: rootlessEnvironment(),
            framework: .init(framework: .unknown, installationState: .notDetected))
        XCTAssertTrue(result.records.contains { $0.framework == .unknown && $0.confidence == .unknown })
        XCTAssertFalse(result.warnings.isEmpty)
    }

    func testRootHidePathTranslationMustComeFromProvider() async {
        let root = "/private/preboot/ABCD/jb-1234"
        let files = FakeFiles(directories: [root + "/usr/lib/TweakInject"])
        let env = DeviceEnvironmentSnapshot(environment: .rootHide, jailbreakRoot: root, osVersion: "iOS", architecture: "arm64", evidence: [])
        let framework = InjectionFrameworkSnapshot(framework: .elleKit, installationState: .installed)
        let result = await InjectionPathDiscoveryService(files: files.access, rootHidePhysicalPathResolver: { suffix in root + suffix }).detectPaths(in: env, framework: framework)
        XCTAssertTrue(result.records.contains { $0.path == root + "/usr/lib/TweakInject" })
    }

    func testRootHideTranslatedPathCannotEscapeTrustedJBRoot() async {
        let root = "/private/preboot/ABCD/jb-1234"
        let expected = root + "/usr/lib/TweakInject"
        let files = FakeFiles(directories: [expected, "/tmp/untrusted/TweakInject"])
        let env = DeviceEnvironmentSnapshot(environment: .rootHide, jailbreakRoot: root, osVersion: "iOS", architecture: "arm64", evidence: [])
        let framework = InjectionFrameworkSnapshot(framework: .elleKit, installationState: .installed)
        let result = await InjectionPathDiscoveryService(files: files.access,
            rootHidePhysicalPathResolver: { _ in "/tmp/untrusted/TweakInject" }).detectPaths(in: env, framework: framework)
        XCTAssertTrue(result.records.contains { $0.path == expected })
        XCTAssertFalse(result.records.contains { $0.path == "/tmp/untrusted/TweakInject" })
    }

    func testGateAllowsAnalysisButRequiresReviewForUnknownFilterSupport() {
        let env = rootlessEnvironment()
        let framework = InjectionFrameworkSnapshot(framework: .elleKit, installationState: .installed,
            capabilities: .init(filterPlists: .unknown, substrateAPI: .supported, managedInjectionDirectory: .supported))
        let paths = InjectionPathSnapshot(records: [.init(framework: .elleKit, role: .primaryInjectionDirectory,
            path: "/var/jb/usr/lib/TweakInject", exists: true, confidence: .verified, source: "test")])
        let decision = EnvironmentGatePolicy().evaluate(environment: env, framework: framework, paths: paths)
        XCTAssertEqual(decision.analysis, .allowed)
        XCTAssertEqual(decision.filterConfiguration, .requiresReview)
        XCTAssertEqual(decision.deploymentPreflight, .candidate)
        XCTAssertFalse(decision.reasons.contains { $0.contains("E6 唯一高权限") })
        XCTAssertTrue(decision.reasons.contains { $0.contains("Persona99 Execution Core") })
    }

    func testGateBlocksConflictingEnvironmentAndSymlinkOnlyDeploymentPath() {
        let env = DeviceEnvironmentSnapshot(environment: .unknown, osVersion: "iOS", architecture: "arm64", evidence: [], hasConflict: true)
        let framework = InjectionFrameworkSnapshot(framework: .elleKit, installationState: .installed)
        let paths = InjectionPathSnapshot(records: [.init(framework: .elleKit, role: .primaryInjectionDirectory,
            path: "/var/jb/usr/lib/TweakInject", exists: true, isSymbolicLink: true,
            resolvedDestination: "/actual/path", confidence: .aliasOnly, source: "test")])
        let decision = EnvironmentGatePolicy().evaluate(environment: env, framework: framework, paths: paths)
        XCTAssertEqual(decision.analysis, .blocked)
        XCTAssertEqual(decision.deploymentPreflight, .blocked)

    }

    func testFilterProfileOnlyExposesDocumentedDimensionsAndNeverMethods() {
        let profile = FrameworkFilterCapabilityRegistry().profile(for: .elleKit)
        let documented = Set(profile.dimensions.filter { $0.capability == .documented }.map(\.dimension))
        XCTAssertEqual(documented, Set([.bundles, .executables, .classes, .coreFoundationVersion]))
        XCTAssertFalse(profile.supportsModeAny)
        XCTAssertTrue(profile.mayRewriteExistingFilter, "ElleKit's documented Bundles-only schema profile is enabled; device acceptance remains separate")
        XCTAssertTrue(profile.unsupportedKeys.contains("Methods"))
        XCTAssertEqual(profile.filterPlistCapability, .unknown)

        let substrate = FrameworkFilterCapabilityRegistry().profile(for: .cydiaSubstrate)
        XCTAssertTrue(substrate.supportsModeAny)
        XCTAssertEqual(substrate.dimensions.first { $0.dimension == .mode }?.capability, .documented)

        let unknown = FrameworkFilterCapabilityRegistry().profile(for: .unknown)
        XCTAssertTrue(unknown.dimensions.allSatisfy { $0.capability == .unknown })
    }

    private func rootlessEnvironment() -> DeviceEnvironmentSnapshot {
        .init(environment: .rootless, jailbreakRoot: "/var/jb", rootSource: "test", osVersion: "iOS test", architecture: "arm64", evidence: [])
    }
}

private struct FakeFiles {
    var regular: Set<String> = []; var directories: Set<String> = []; var symlinks: [String: String] = [:]
    var text: [String: String] = [:]; var machO: Set<String>? = nil
    var access: FrameworkFileAccess {
        .init(isRegularFile: { regular.contains($0) }, isDirectory: { directories.contains($0) },
              isSymlink: { symlinks[$0] != nil }, symlinkDestination: { symlinks[$0] }, readText: { text[$0] },
              hasMachOMagic: { machO?.contains($0) ?? regular.contains($0) })
    }
}
