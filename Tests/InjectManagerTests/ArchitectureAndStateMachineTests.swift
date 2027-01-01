import XCTest
@testable import InjectManager

private enum SHA256TestAccess { static func hash(_ data: Data) -> String { SHA256Hasher.hash(data) } }

final class ArchitectureAndStateMachineTests: XCTestCase {
    func testExactlyNineBusinessCapabilities() {
        XCTAssertEqual(BusinessCapability.allCases.count, 9)
        XCTAssertEqual(CapabilityRegistry.descriptors.count, 9)
        XCTAssertEqual(Set(CapabilityRegistry.descriptors.map(\.capability)).count, 9)
    }

    func testInstallJobReducerEnforcesLegalTransitions() throws {
        var job = InstallJob(operation: .install)
        job = try InstallJobReducer.reduce(job, event: .inputIdentified)
        job = try InstallJobReducer.reduce(job, event: .packageClassified)
        job = try InstallJobReducer.reduce(job, event: .routeSelected)
        job = try InstallJobReducer.reduce(job, event: .installationPlanned)
        job = try InstallJobReducer.reduce(job, event: .executionStarted)
        XCTAssertEqual(job.state, .executing)
        XCTAssertEqual(job.revision, 5)
        XCTAssertThrowsError(try InstallJobReducer.reduce(job, event: .completed))
    }

    func testBinaryCoreParsesThinMachOAndReturnsPerSliceObjectiveCEvidence() async throws {
        var bytes = Data([0xcf, 0xfa, 0xed, 0xfe]) // MH_MAGIC_64, little endian
        func append32(_ value: UInt32) { for shift in stride(from: 0, through: 24, by: 8) { bytes.append(UInt8((value >> UInt32(shift)) & 0xff)) } }
        append32(0x0100000c) // CPU_TYPE_ARM64
        append32(0)
        append32(6) // MH_DYLIB
        append32(0) // ncmds
        append32(0) // sizeofcmds
        append32(0) // flags
        append32(0) // reserved
        let core = DefaultBinaryIntelligenceCore()
        let report = try await core.analyze(.init(inputID: "fixture-1", relativePath: "Fixture.dylib", data: bytes))
        XCTAssertEqual(report.sliceCount, 1)
        XCTAssertEqual(report.architectures, ["arm64"])
        XCTAssertEqual(report.slices.first?.objectiveC.hasObjectiveCSectionEvidence, false)
        XCTAssertEqual(report.schemaVersion, BinaryEvidenceReport.currentSchemaVersion)
        XCTAssertEqual(report.contentSHA256?.count, 64)
        XCTAssertTrue(report.unavailableCapabilities.isEmpty)
    }

    func testCoreRecognizesObjectiveCSectionFromParsedSectionTable() async throws {
        var bytes = Data([0xcf, 0xfa, 0xed, 0xfe])
        func append32(_ value: UInt32) { for shift in stride(from: 0, through: 24, by: 8) { bytes.append(UInt8((value >> UInt32(shift)) & 0xff)) } }
        func append64(_ value: UInt64) { for shift in stride(from: 0, through: 56, by: 8) { bytes.append(UInt8((value >> UInt64(shift)) & 0xff)) } }
        func appendFixed(_ value: String, count: Int) { let raw = Array(value.utf8.prefix(count)); bytes.append(contentsOf: raw); if raw.count < count { bytes.append(contentsOf: repeatElement(0, count: count - raw.count)) } }
        append32(0x0100000c); append32(0); append32(6); append32(1); append32(152); append32(0); append32(0)
        append32(0x19); append32(152); appendFixed("__DATA", count: 16)
        append64(0x1000); append64(0x1000); append64(0x100); append64(0x80); append32(7); append32(3); append32(1); append32(0)
        appendFixed("__objc_classlist", count: 16); appendFixed("__DATA", count: 16)
        append64(0x1000); append64(8); append32(0x100); append32(3); append32(0); append32(0); append32(0); append32(0); append32(0); append32(0)
        if bytes.count < 0x200 { bytes.append(contentsOf: repeatElement(0, count: 0x200 - bytes.count)) }
        let report = try await DefaultBinaryIntelligenceCore().analyze(.init(inputID: "objc-section", relativePath: "Plugin.dylib", data: bytes))
        XCTAssertTrue(report.slices[0].objectiveC.hasObjectiveCSectionEvidence)
        XCTAssertEqual(report.slices[0].objectiveC.recognizedObjectiveCSections, ["__DATA,__objc_classlist"])
    }

    func testSHA256AndExpectedDigestIntegrityGate() async throws {
        XCTAssertEqual(SHA256TestAccess.hash(Data("abc".utf8)), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        let bytes = Data([0xcf,0xfa,0xed,0xfe] + Array(repeating: UInt8(0), count: 28))
        let core = DefaultBinaryIntelligenceCore()
        do {
            _ = try await core.analyze(.init(inputID: "bad-digest", relativePath: "x", data: bytes, expectedSHA256: String(repeating: "0", count: 64)))
            XCTFail("Expected digest mismatch")
        } catch let error as BinaryIntelligenceError {
            if case .integrityMismatch = error { } else { XCTFail("Unexpected error: \(error)") }
        }
    }

    func testUnsupportedCoreCapabilitiesAreReportedNotPretended() async throws {
        var bytes = Data([0xcf, 0xfa, 0xed, 0xfe])
        func append32(_ value: UInt32) { for shift in stride(from: 0, through: 24, by: 8) { bytes.append(UInt8((value >> UInt32(shift)) & 0xff)) } }
        append32(0x0100000c); append32(0); append32(6); append32(0); append32(0); append32(0); append32(0)
        let report = try await DefaultBinaryIntelligenceCore().analyze(.init(inputID: "cap", relativePath: "x", data: bytes, requestedCapabilities: [.machOHeader, .objectiveCMetadata, .dyldSharedCache]))
        XCTAssertEqual(report.availableCapabilities, [.machOHeader, .objectiveCMetadata])
        XCTAssertEqual(report.unavailableCapabilities, [.dyldSharedCache])
        XCTAssertEqual(report.slices.first?.objectiveCMetadata?.parsedClassCount, 0)
    }

    func testCoreExposesMigratedObjectiveCMetadataAndLinkEditFoundation() async throws {
        var bytes = Data([0xcf, 0xfa, 0xed, 0xfe])
        func append32(_ value: UInt32) { for shift in stride(from: 0, through: 24, by: 8) { bytes.append(UInt8((value >> UInt32(shift)) & 0xff)) } }
        append32(0x0100000c); append32(0); append32(6); append32(0); append32(0); append32(0); append32(0)
        let report = try await DefaultBinaryIntelligenceCore().analyze(.init(inputID: "foundation", relativePath: "empty-metadata", data: bytes,
            requestedCapabilities: [.machOHeader, .objectiveCMetadata, .linkEdit, .chainedFixups]))
        XCTAssertTrue(report.availableCapabilities.contains(.objectiveCMetadata))
        XCTAssertTrue(report.availableCapabilities.contains(.linkEdit))
        XCTAssertTrue(report.availableCapabilities.contains(.chainedFixups))
        XCTAssertEqual(report.slices.first?.objectiveCMetadata?.parsedClassCount, 0)
        XCTAssertEqual(report.slices.first?.linkEdit?.symbols.count, 0)
    }

    func testMigratedObjectiveCABIProfilesMatchBuild38Contracts() {
        let abi32 = MachOObjectiveCClassABIDescriptor(is64Bit: false)
        XCTAssertEqual(abi32.classDataBitsOffset, 16)
        XCTAssertEqual(abi32.classROBasePropertiesOffset, 36)
        let abi64 = MachOObjectiveCClassABIDescriptor(is64Bit: true)
        XCTAssertEqual(abi64.classDataBitsOffset, 32)
        XCTAssertEqual(abi64.classROBasePropertiesOffset, 64)
        XCTAssertEqual(MachOObjectiveCProtocolABIDescriptor(is64Bit: true).sizeAndFlagsOffset, 64)
        XCTAssertEqual(MachOObjectiveCCategoryABIDescriptor(is64Bit: true).extendedSize, 56)
    }

    func testBuild38RealPluginFixtureProducesObjectiveCAndLinkEditEvidenceThroughCore() async throws {
        let fixture = try XCTUnwrap(TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        let data = try Data(contentsOf: fixture)
        let report = try await DefaultBinaryIntelligenceCore().analyze(.init(inputID: "build38-real-fixture", relativePath: "real-plugin-BDTBNoAds.dylib", data: data,
            requestedCapabilities: [.machOHeader, .loadCommands, .sections, .dependencies, .objectiveCSections, .objectiveCMetadata, .linkEdit, .symbolTable, .exports, .binds, .chainedFixups]))
        let slice = try XCTUnwrap(report.slices.first)
        XCTAssertTrue(slice.objectiveC.hasObjectiveCSectionEvidence)
        XCTAssertGreaterThan(slice.objectiveCMetadata?.parsedClassCount ?? 0, 0)
        XCTAssertGreaterThan(slice.objectiveCMetadata?.parsedProtocolCount ?? 0, 0)
        XCTAssertGreaterThan(slice.objectiveCMetadata?.objects.flatMap(\.methods).count ?? 0, 0)
        XCTAssertGreaterThan(slice.objectiveCMetadata?.objects.reduce(0, { $0 + $1.ivars.count }) ?? 0, 0)
        XCTAssertGreaterThan(slice.objectiveCMetadata?.objects.reduce(0, { $0 + $1.properties.count }) ?? 0, 0)
        XCTAssertGreaterThan(slice.linkEdit?.symbols.count ?? 0, 0)
        XCTAssertTrue(slice.linkEdit?.exports.isEmpty == false || slice.linkEdit?.symbols.isEmpty == false)
        XCTAssertTrue(report.availableCapabilities.contains(.objectiveCMetadata))
        XCTAssertTrue(report.availableCapabilities.contains(.linkEdit))
        XCTAssertFalse(slice.objectiveCMetadata?.diagnostics.isEmpty ?? true)
    }

    func testBinaryCoreRejectsNonMachOBytes() async {
        let core = DefaultBinaryIntelligenceCore()
        do {
            _ = try await core.analyze(.init(inputID: "bad", relativePath: "not-a-binary", data: Data([1,2,3,4])))
            XCTFail("Expected malformed input")
        } catch { XCTAssertTrue(error is BinaryIntelligenceError) }
    }
}
