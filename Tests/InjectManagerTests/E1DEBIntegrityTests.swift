import XCTest
@testable import InjectManager

final class E1DEBIntegrityTests: XCTestCase {
    func testBuild38CompleteRootlessDEBIsDeeplyValidated() async throws {
        let url = TestFixtures.url("Build38-DEB/valid-rootless.deb")
        let evidence = await DEBIntegrityInspectionService(binaryCore: DefaultBinaryIntelligenceCore()).inspect(url)
        XCTAssertEqual(evidence.integrity, .complete, evidence.diagnostics.joined(separator: "\n"))
        XCTAssertEqual(evidence.layout, .rootless)
        XCTAssertEqual(evidence.businessType, .unknown)
        XCTAssertTrue(evidence.hasControlArchive)
        XCTAssertTrue(evidence.hasPayloadArchive)
        XCTAssertNotNil(evidence.provenance.sourceSHA256)
        XCTAssertNotNil(evidence.evidenceDigest)
    }

    func testBuild38DataOnlyDEBRemainsIncompleteAndNotAutomaticallyPlugin() async throws {
        let url = TestFixtures.url("Build38-DEB/incomplete-data-only.deb")
        let evidence = await DEBIntegrityInspectionService(binaryCore: DefaultBinaryIntelligenceCore()).inspect(url)
        XCTAssertEqual(evidence.integrity, .incompleteUsable, evidence.diagnostics.joined(separator: "\n"))
        XCTAssertFalse(evidence.hasControlArchive)
        XCTAssertTrue(evidence.hasPayloadArchive)
        XCTAssertFalse(evidence.components.isEmpty, "Validated incomplete Payload should still produce component evidence")
        XCTAssertNotEqual(evidence.businessType, .plugin)
    }

    func testIncompleteDEBStillSeparatesPluginFromSoftwareUsingPayloadEvidence() async {
        let plugin = await DEBIntegrityInspectionService(binaryCore: DefaultBinaryIntelligenceCore()).inspect(
            TestFixtures.url("incomplete-plugin-data-only.deb"))
        XCTAssertEqual(plugin.integrity, .incompleteUsable)
        XCTAssertEqual(plugin.businessType, .plugin)
        XCTAssertFalse(plugin.hasControlArchive)
        XCTAssertTrue(plugin.hasPayloadArchive)

        let software = await DEBIntegrityInspectionService(binaryCore: DefaultBinaryIntelligenceCore()).inspect(
            TestFixtures.url("incomplete-software-data-only.deb"))
        XCTAssertEqual(software.integrity, .incompleteUsable)
        XCTAssertEqual(software.businessType, .software)
        XCTAssertFalse(software.hasControlArchive)
        XCTAssertTrue(software.hasPayloadArchive)
    }

    func testDEBPayloadMachOIsAnalyzedThroughSharedBinaryCore() async throws {
        let url = TestFixtures.url("Build38-DEB/real-plugin-with-macho.deb")
        let evidence = await DEBIntegrityInspectionService(binaryCore: DefaultBinaryIntelligenceCore()).inspect(url)
        XCTAssertEqual(evidence.integrity, .complete, evidence.diagnostics.joined(separator: "\n"))
        XCTAssertEqual(evidence.businessType, .plugin)
        let binary = try XCTUnwrap(evidence.components.first { $0.relativePath.contains("Fixture.dylib") })
        XCTAssertEqual(binary.kind, .dynamicLibrary)
        XCTAssertNotNil(binary.binaryEvidence)
        XCTAssertFalse(binary.binaryEvidence?.slices.isEmpty ?? true)
    }


    func testFilterKitCompressionCorpusSupportsAllFiveDEBCompressionVariants() async {
        for name in ["f2-gzip.deb", "f2-xz.deb", "f2-zstd.deb", "f2-bz2.deb", "f2-lzma.deb"] {
            let url = TestFixtures.url("FilterKit-DEB/" + name)
            let evidence = await DEBIntegrityInspectionService().inspect(url)
            XCTAssertEqual(evidence.integrity, .complete, "\(name): \(evidence.diagnostics)")
            XCTAssertEqual(evidence.packageIdentifier, "com.filterkit.f2fixture")
        }
    }

    func testFilterKitRealPackageCorpusPreservesLayoutEvidence() async {
        for name in ["real-sileo-rootless.deb", "real-zebra-rootless.deb", "real-roothide-manager.deb"] {
            let url = TestFixtures.url("FilterKit-DEB/" + name)
            let evidence = await DEBIntegrityInspectionService().inspect(url)
            XCTAssertEqual(evidence.integrity, .complete, "\(name): \(evidence.diagnostics)")
            if name == "real-roothide-manager.deb" { XCTAssertEqual(evidence.layout, .rootHide) }
            else { XCTAssertEqual(evidence.layout, .rootless) }
            if name == "real-sileo-rootless.deb" { XCTAssertEqual(evidence.businessType, .software, evidence.diagnostics.joined(separator: "\n")) }
        }
    }

    func testFilterKitAdversarialAndIncompleteCorpusNeverBecomesComplete() async {
        for name in ["f2-incomplete-data-only.deb", "f2-traversal.deb", "f2-symlink.deb"] {
            let url = TestFixtures.url("FilterKit-DEB/" + name)
            let evidence = await DEBIntegrityInspectionService().inspect(url)
            XCTAssertNotEqual(evidence.integrity, .complete, "\(name)")
        }
    }

}
