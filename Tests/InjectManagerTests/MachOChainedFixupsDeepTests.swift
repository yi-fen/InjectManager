import XCTest
@testable import InjectManager

final class MachOChainedFixupsDeepTests: XCTestCase {
    private func fixture(pointerFormat: UInt16, rawPointer: UInt64, pointerWidth: Int = 8,
                         importWord: UInt32 = 1, importFormat: UInt32 = 1,
                         importTableAddend: Int64 = 0, symbol: String = "_fixture_symbol",
                         sharedCacheBase: UInt64? = nil) -> (Data, MachOSliceDescriptor) {
        let fileSize = 0x1000
        var bytes = [UInt8](repeating: 0, count: fileSize)
        func put16(_ value: UInt16, _ offset: Int) { for i in 0..<2 { bytes[offset+i] = UInt8((value >> (i*8)) & 0xff) } }
        func put32(_ value: UInt32, _ offset: Int) { for i in 0..<4 { bytes[offset+i] = UInt8((value >> (i*8)) & 0xff) } }
        func put64(_ value: UInt64, _ offset: Int) { for i in 0..<8 { bytes[offset+i] = UInt8((value >> (i*8)) & 0xff) } }
        // 64-bit little-endian Mach-O header.
        put32(0xfeedfacf, 0); put32(0x0100000c, 4); put32(2, 8); put32(6, 12)
        put32(2, 16); put32(88, 20)
        // One __TEXT segment, file-backed for the entire synthetic slice.
        put32(0x19, 32); put32(72, 36)
        for (i, c) in "__TEXT".utf8.enumerated() { bytes[40+i] = c }
        put64(0x1_0000_0000, 56); put64(0x1000, 64); put64(0, 72); put64(0x1000, 80)
        put32(7, 88); put32(5, 92)
        // Chained fixups payload at 0x200; two imports exercise table-index decoding.
        let importEntrySize = importFormat == 1 ? 4 : (importFormat == 2 ? 8 : 16)
        let symbolsOffset = 60 + 2 * importEntrySize
        let payloadSize = symbolsOffset + symbol.utf8.count + 1
        put32(0x80000034, 104); put32(16, 108); put32(0x200, 112); put32(UInt32(payloadSize), 116)
        let p = 0x200
        put32(0, p); put32(28, p+4); put32(60, p+8); put32(UInt32(symbolsOffset), p+12)
        put32(2, p+16); put32(importFormat, p+20); put32(0, p+24)
        // starts_in_image: seg_count=1, segment info offset=8.
        put32(1, p+28); put32(8, p+32)
        // starts_in_segment, 24 bytes including one page_start.
        put32(24, p+36); put16(0x1000, p+40); put16(pointerFormat, p+42)
        put64(0, p+44); put32(0, p+52); put16(1, p+56); put16(0x300, p+58)
        if importFormat == 1 {
            put32(importWord, p+60); put32(0, p+64)
        } else if importFormat == 2 {
            put32(importWord, p+60); put32(UInt32(bitPattern: Int32(truncatingIfNeeded: importTableAddend)), p+64)
            put32(0, p+68); put32(0, p+72)
        } else {
            put16(UInt16(truncatingIfNeeded: importWord), p+60); put16(0, p+62)
            put32(0, p+64); put64(UInt64(bitPattern: importTableAddend), p+68)
        }
        for (i, c) in symbol.utf8.enumerated() { bytes[p+symbolsOffset+i] = c }
        bytes[p+symbolsOffset+symbol.utf8.count] = 0
        if pointerWidth == 4 { put32(UInt32(truncatingIfNeeded: rawPointer), 0x300) }
        else { put64(rawPointer, 0x300) }
        let slice = MachOSliceDescriptor(fileOffset: 0, fileSize: UInt64(fileSize), architecture: "arm64",
            cpuType: 0x0100000c, cpuSubtype: 0, fileType: 6, is64Bit: true, uuid: nil,
            platform: nil, minimumOS: nil, sdk: nil, installName: nil, dylibTimestamp: nil,
            dylibCurrentVersion: nil, dylibCompatibilityVersion: nil, sourceVersion: nil,
            dependencies: [], rpaths: [], segments: ["__TEXT"], sectionCount: 0, symbolCount: nil,
            hasExportsTrie: false, hasChainedFixups: true, diagnostics: [],
            sharedCacheBaseVMAddress: sharedCacheBase)
        return (Data(bytes), slice)
    }

    func testARM64EUserlandBindResolvesImportAndAddend() throws {
        let raw = (UInt64(1) << 62) | (UInt64(3) << 32)
        let (data, slice) = fixture(pointerFormat: 9, rawPointer: raw)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.count, 1)
        XCTAssertEqual(report.pointers[0].source, .chainedBind)
        XCTAssertEqual(report.pointers[0].symbolName, "_fixture_symbol")
        XCTAssertEqual(report.pointers[0].addend, 3)
        XCTAssertEqual(report.pointers[0].slotVMAddress, 0x1_0000_0300)
    }

    func testImportAddendFormatTwoCombinesWithPointerAddend() throws {
        let raw = (UInt64(1) << 62) | (UInt64(4) << 32)
        let (data, slice) = fixture(pointerFormat: 9, rawPointer: raw, importFormat: 2, importTableAddend: 7)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .chainedBind)
        XCTAssertEqual(report.pointers.first?.addend, 11)
    }

    func testImportAddend64FormatThreePreservesWideAddend() throws {
        let raw = (UInt64(1) << 62) | (UInt64(4) << 32)
        let wideAddend: Int64 = 0x1_0000_0000
        let (data, slice) = fixture(pointerFormat: 9, rawPointer: raw, importFormat: 3, importTableAddend: wideAddend)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .chainedBind)
        XCTAssertEqual(report.pointers.first?.addend, wideAddend + 4)
    }

    func testARM64EBindRejectsNonzeroReservedOrdinalPadding() throws {
        let raw = (UInt64(1) << 62) | (UInt64(1) << 16)
        let (data, slice) = fixture(pointerFormat: 9, rawPointer: raw)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .unresolved)
        XCTAssertTrue(report.pointers.first?.diagnostics.first?.contains("reserved/zero field") == true)
    }

    func testGeneric64RebaseRejectsNonzeroReservedBits() throws {
        let raw = UInt64(1) << 44
        let (data, slice) = fixture(pointerFormat: 2, rawPointer: raw)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .unresolved)
        XCTAssertTrue(report.pointers.first?.diagnostics.first?.contains("reserved bits") == true)
    }

    func testARM64EAuthenticatedRebasePreservesPACMetadata() throws {
        let target: UInt64 = 0x1234
        let diversity: UInt64 = 0x4567
        let raw = target | (diversity << 32) | (UInt64(1) << 48) | (UInt64(2) << 49) | (UInt64(1) << 63)
        let (data, slice) = fixture(pointerFormat: 9, rawPointer: raw)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        let pointer = try XCTUnwrap(report.pointers.first)
        XCTAssertEqual(pointer.source, .chainedRebase)
        XCTAssertEqual(pointer.targetVMAddress, 0x1_0000_1234)
        XCTAssertTrue(pointer.isAuthenticated)
        XCTAssertEqual(pointer.authenticationKey, 2)
        XCTAssertEqual(pointer.diversity, 0x4567)
        XCTAssertTrue(pointer.addressDiversity)
    }

    func testARM64EUserland24BindUses24BitOrdinal() throws {
        let raw = (UInt64(1) << 62) | 0x0000_0001
        let (data, slice) = fixture(pointerFormat: 12, rawPointer: raw)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .chainedBind)
        XCTAssertEqual(report.pointers.first?.importOrdinal, 1)
    }

    func testARM64EFormatOneRebaseUsesEncodedVMAddress() throws {
        let raw = UInt64(0x1_0000_0456)
        let (data, slice) = fixture(pointerFormat: 1, rawPointer: raw)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .chainedRebase)
        XCTAssertEqual(report.pointers.first?.targetVMAddress, raw)
    }

    func testARM64EKernelFormatSevenRebaseUsesImageRelativeOffset() throws {
        let raw = UInt64(0x456)
        let (data, slice) = fixture(pointerFormat: 7, rawPointer: raw)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .chainedRebase)
        XCTAssertEqual(report.pointers.first?.targetVMAddress, 0x1_0000_0456)
    }

    func testARM64EFirmwareFormatTenUsesVMAddressAndFourByteStride() throws {
        let raw = UInt64(0x1_0000_0678)
        let (data, slice) = fixture(pointerFormat: 10, rawPointer: raw)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .chainedRebase)
        XCTAssertEqual(report.pointers.first?.targetVMAddress, raw)
    }

    func testARM64ESharedCacheFormatUsesExplicitCacheBase() throws {
        let cacheBase: UInt64 = 0x1_8000_0000
        let target: UInt64 = 0x1234
        let high8: UInt64 = 0xAB
        let raw = target | (high8 << 34)
        let (data, slice) = fixture(pointerFormat: 13, rawPointer: raw, sharedCacheBase: cacheBase)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .chainedRebase)
        XCTAssertEqual(report.pointers.first?.targetVMAddress, 0xAB00_0001_8000_1234)
    }

    func testMultiStartPageUsesOverflowEntriesAfterPageStartArray() throws {
        let (original, slice) = fixture(pointerFormat: 9, rawPointer: UInt64(1) << 62)
        var data = original
        func put16(_ value: UInt16, _ offset: Int) {
            data[offset] = UInt8(value & 0xff); data[offset+1] = UInt8(value >> 8)
        }
        func put32(_ value: UInt32, _ offset: Int) {
            for i in 0..<4 { data[offset+i] = UInt8((value >> (i*8)) & 0xff) }
        }
        func put64(_ value: UInt64, _ offset: Int) {
            for i in 0..<8 { data[offset+i] = UInt8((value >> (i*8)) & 0xff) }
        }
        let payload = 0x200
        put32(88, 116)
        put32(64, payload+8); put32(72, payload+12)
        put32(28, payload+36)
        put16(0x8001, payload+58)
        put16(0x0300, payload+60); put16(0x8400, payload+62)
        put32(1, payload+64); put32(0, payload+68)
        let name = Array("_fixture_symbol".utf8) + [0]
        for (index, byte) in name.enumerated() { data[payload+72+index] = byte }
        put64(UInt64(1) << 62, 0x400)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.count, 2)
        XCTAssertTrue(report.pointers.allSatisfy { $0.source == .chainedBind })
        XCTAssertEqual(Set(report.pointers.map(\.slotFileOffset)), Set([UInt64(0x300), UInt64(0x400)]))
    }

    func testSegmentedPointerFormatResolvesSegmentIndexAndOffset() throws {
        let raw = UInt64(0x234)
        let (data, slice) = fixture(pointerFormat: 14, rawPointer: raw)
        let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
        XCTAssertEqual(report.pointers.first?.source, .chainedRebase)
        XCTAssertEqual(report.pointers.first?.targetVMAddress, 0x1_0000_0234)
    }
    func testAllFourteenPointerFormatsHaveExplicitStaticResolutionBehavior() throws {
        let cacheBase: UInt64 = 0x1_8000_0000
        let cases: [(UInt16, UInt64, Int, UInt64?, MachOPointerSource)] = [
            (1, 0x123, 8, nil, .chainedRebase),
            (2, 0x123, 8, nil, .chainedRebase),
            (3, 0, 4, nil, .chainedRebase),
            (4, 0x123, 4, cacheBase, .chainedRebase),
            (5, 0x123, 4, nil, .chainedRebase),
            (6, 0x123, 8, nil, .chainedRebase),
            (7, 0x123, 8, nil, .chainedRebase),
            (8, 0x123, 8, nil, .unresolved),
            (9, 0x123, 8, nil, .chainedRebase),
            (10, 0x123, 8, nil, .chainedRebase),
            (11, 0x123, 8, nil, .unresolved),
            (12, 0x123, 8, nil, .chainedRebase),
            (13, 0x123, 8, cacheBase, .chainedRebase),
            (14, 0x234, 8, nil, .chainedRebase)
        ]
        for (format, raw, width, base, expectedSource) in cases {
            let (data, slice) = fixture(pointerFormat: format, rawPointer: raw,
                                        pointerWidth: width, sharedCacheBase: base)
            let report = try MachOChainedPointerResolutionAnalyzer().analyze(data: data, slice: slice)
            let pointer = try XCTUnwrap(report.pointers.first, "format \(format) must produce evidence")
            XCTAssertEqual(pointer.pointerFormat, format)
            XCTAssertEqual(pointer.source, expectedSource, "unexpected result for pointer format \(format)")
            if expectedSource == .unresolved {
                XCTAssertFalse(pointer.diagnostics.isEmpty)
            } else {
                XCTAssertNotNil(pointer.targetVMAddress, "resolved format \(format) must have a target")
            }
        }
    }

}
