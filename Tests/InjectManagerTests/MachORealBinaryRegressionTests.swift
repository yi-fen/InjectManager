import XCTest
@testable import InjectManager

final class MachORealBinaryRegressionTests: XCTestCase {
    private func fixture(_ name: String) throws -> Data {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures/\(name).dylib")
        return try Data(contentsOf: url)
    }

    func testRealARM64EClassicThreadedBindBinaryAcrossHeaderAndLinkEditLayers() async throws {
        let data = try fixture("real-arm64e-threaded-bind-cs")
        let summary = try await DefaultMachOSliceAnalyzer().analyze(data: data)
        XCTAssertEqual(summary.slices.count, 1)
        XCTAssertTrue(summary.slices[0].architecture.lowercased().contains("arm64e"))
        let linkEdit = try MachOLinkEditEvidenceAnalyzer().analyze(data: data, slices: summary.slices)
        XCTAssertEqual(linkEdit.slices.count, 1)
        XCTAssertGreaterThanOrEqual(linkEdit.slices[0].binds.count, 35, "Real threaded bind stream must resolve the ordinal table into concrete pointer-slot evidence")
        XCTAssertTrue(linkEdit.slices[0].binds.contains { $0.stream == "regular" && $0.vmAddress != nil && $0.fileOffset != nil })
    }

    func testRealUniversalKSongBinaryAnalyzesEachArchitecture() async throws {
        let data = try fixture("real-plugin-KSong")
        let summary = try await DefaultMachOSliceAnalyzer().analyze(data: data)
        XCTAssertGreaterThanOrEqual(summary.slices.count, 2)
        XCTAssertTrue(summary.slices.contains { $0.architecture.lowercased().contains("arm64") })
        let linkEdit = try MachOLinkEditEvidenceAnalyzer().analyze(data: data, slices: summary.slices)
        XCTAssertEqual(linkEdit.slices.count, summary.slices.count)
        let chainedSlices = summary.slices.enumerated().filter { $0.element.hasChainedFixups }
        XCTAssertEqual(chainedSlices.count, 2, "KSong fixture contains arm64 and arm64e chained-fixup slices")
        for (index, slice) in chainedSlices {
            let report = try MachOChainedPointerResolutionAnalyzer().analyze(
                data: data, slice: slice, classicBinds: linkEdit.slices[index].binds)
            XCTAssertFalse(report.pointers.isEmpty)
            XCTAssertTrue(report.pointers.allSatisfy { $0.slotFileOffset == nil || $0.slotFileOffset! < slice.fileSize })
            let formats = Set(report.pointers.compactMap(\.pointerFormat))
            if slice.architecture.lowercased().contains("arm64e") {
                XCTAssertTrue(formats.contains(12), "arm64e slice must exercise USERLAND24")
            } else {
                XCTAssertTrue(formats.contains(6), "arm64 slice must exercise 64_OFFSET")
            }
            XCTAssertTrue(report.pointers.contains { $0.source == .chainedBind && $0.symbolName == "_MSHookMessageEx" })
        }
    }

    func testRealBDTBPluginBinaryPreservesHeaderAndLinkEditEvidence() async throws {
        let data = try fixture("real-plugin-BDTBNoAds")
        let summary = try await DefaultMachOSliceAnalyzer().analyze(data: data)
        XCTAssertFalse(summary.slices.isEmpty)
        let linkEdit = try MachOLinkEditEvidenceAnalyzer().analyze(data: data, slices: summary.slices)
        XCTAssertEqual(linkEdit.slices.count, summary.slices.count)
        XCTAssertTrue(linkEdit.slices.allSatisfy { $0.symbols.count >= 0 && $0.exports.count >= 0 })
        let bindCounts = Dictionary(grouping: linkEdit.slices[0].binds, by: \.stream).mapValues(\.count)
        XCTAssertEqual(bindCounts["regular"], 269, "Regular bind count must match llvm-objdump --bind")
        XCTAssertEqual(bindCounts["lazy"], 83, "Lazy bind count must match llvm-objdump --lazy-bind")
    }
    func testRealThreadedBindOrdinalTableRejectsOversizedULEBCount() async throws {
        let original = try fixture("real-arm64e-threaded-bind-cs")
        var corrupted = original
        func read32(_ offset: Int) -> UInt32 {
            UInt32(corrupted[offset]) | UInt32(corrupted[offset + 1]) << 8 |
            UInt32(corrupted[offset + 2]) << 16 | UInt32(corrupted[offset + 3]) << 24
        }
        let commandCount = Int(read32(16))
        var cursor = 32
        var bindOffset: Int?
        for _ in 0..<commandCount {
            let command = read32(cursor)
            let commandSize = Int(read32(cursor + 4))
            if command == 0x22 || command == 0x80000022 {
                bindOffset = Int(read32(cursor + 16))
                break
            }
            cursor += commandSize
        }
        let offset = try XCTUnwrap(bindOffset)
        XCTAssertEqual(corrupted[offset], 0xD0)
        corrupted.replaceSubrange((offset + 1)..<(offset + 2), with: [0xFF, 0xFF, 0xFF, 0xFF, 0x7F])
        let summary = try await DefaultMachOSliceAnalyzer().analyze(data: corrupted)
        XCTAssertThrowsError(try MachOLinkEditEvidenceAnalyzer().analyze(data: corrupted, slices: summary.slices))
    }

    func testExtendedRealBinaryCorpusAcrossAllArchitectures() async throws {
        let names = ["real-libcrypto", "real-mojiweather", "real-baidutieba", "real-libxar",
                     "real-libiosexec", "real-libintl", "real-txsp"]
        var analyzedSliceCount = 0
        for name in names {
            let data = try fixture(name)
            let summary = try await DefaultMachOSliceAnalyzer().analyze(data: data)
            XCTAssertFalse(summary.slices.isEmpty, "\(name) must contain at least one Mach-O slice")
            let linkEdit = try MachOLinkEditEvidenceAnalyzer().analyze(data: data, slices: summary.slices)
            XCTAssertEqual(linkEdit.slices.count, summary.slices.count, "\(name) LinkEdit slice count mismatch")
            for (index, slice) in summary.slices.enumerated() where slice.hasChainedFixups {
                let report = try MachOChainedPointerResolutionAnalyzer().analyze(
                    data: data, slice: slice, classicBinds: linkEdit.slices[index].binds)
                XCTAssertTrue(report.pointers.allSatisfy { $0.slotFileOffset == nil || $0.slotFileOffset! < slice.fileSize },
                    "\(name) emitted a pointer slot outside its slice")
            }
            analyzedSliceCount += summary.slices.count
        }
        XCTAssertGreaterThanOrEqual(analyzedSliceCount, 10,
            "Extended real corpus must cover legacy 32-bit and modern arm64/arm64e slices")
    }

}
