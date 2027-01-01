import XCTest
@testable import InjectManager

final class MachOHeaderFATLoadCommandTests: XCTestCase {
    func testParsesValidThin64HeaderAndLoadCommands() async throws {
        let result = try await DefaultMachOSliceAnalyzer().analyze(data: thin64())
        XCTAssertEqual(result.sliceCount, 1)
        XCTAssertEqual(result.slices.first?.architecture, "arm64")
        XCTAssertEqual(result.slices.first?.uuid, "00000000-0000-0000-0000-000000000000")
    }


    func testParses32BitLittleEndianMachOHeader() async throws {
        let result = try await DefaultMachOSliceAnalyzer().analyze(data: thin32(bigEndian: false))
        XCTAssertEqual(result.slices.first?.architecture, "arm")
        XCTAssertFalse(result.slices.first?.is64Bit ?? true)
    }

    func testParses32BitBigEndianMachOHeader() async throws {
        let result = try await DefaultMachOSliceAnalyzer().analyze(data: thin32(bigEndian: true))
        XCTAssertEqual(result.slices.first?.cpuType, 12)
        XCTAssertFalse(result.slices.first?.is64Bit ?? true)
    }

    func testParsesValidFAT32AndChecksEmbeddedArchitecture() async throws {
        let result = try await DefaultMachOSliceAnalyzer().analyze(data: fat32())
        XCTAssertFalse(result.isUniversal)
        XCTAssertEqual(result.slices.first?.cpuType, 0x0100000c)
        XCTAssertEqual(result.slices.first?.fileOffset, 0x1000)
    }

    func testRejectsFATSliceOffsetThatViolatesAlignment() async {
        var bytes = fat32(offset: 0x1001)
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: bytes)
            XCTFail("Expected misaligned FAT slice to be rejected")
        } catch { XCTAssertTrue(error is MachOParseError) }
        bytes.removeAll(keepingCapacity: false)
    }

    func testRejectsFATArchitectureThatDoesNotMatchThinHeader() async {
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: fat32(cpu: 7))
            XCTFail("Expected CPU mismatch")
        } catch { XCTAssertTrue(error.localizedDescription.contains("does not match")) }
    }

    func testRejectsDuplicateFATCPUSubtypeEntries() async {
        var bytes = fat32()
        // Duplicate the sole architecture table entry and point it at a disjoint aligned slice.
        bytes[4] = 0; bytes[5] = 0; bytes[6] = 0; bytes[7] = 2
        bytes.replaceSubrange(28..<48, with: bytes[8..<28])
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: bytes)
            XCTFail("Expected duplicate architecture rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("duplicate CPU")) }
    }

    func testRejectsMisaligned64BitLoadCommandSize() async {
        var bytes = thin64(commandSize: 12, sizeofcmds: 16)
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: bytes)
            XCTFail("Expected invalid cmdsize")
        } catch { XCTAssertTrue(error.localizedDescription.contains("alignment")) }
        bytes.removeAll(keepingCapacity: false)
    }

    func testRejectsImpossibleCommandCountBeforeIteration() async {
        var bytes = thin64(sizeofcmds: 8, ncmds: 2)
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: bytes)
            XCTFail("Expected impossible ncmds")
        } catch { XCTAssertTrue(error.localizedDescription.contains("cannot fit")) }
        bytes.removeAll(keepingCapacity: false)
    }

    func testRejectsNonzeroMachHeader64ReservedField() async {
        var bytes = thin64()
        bytes[28] = 1
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: bytes)
            XCTFail("Expected reserved field rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("reserved")) }
    }


    func testParsesValidFAT64() async throws {
        let result = try await DefaultMachOSliceAnalyzer().analyze(data: fat64())
        XCTAssertEqual(result.sliceCount, 1)
        XCTAssertEqual(result.slices.first?.architecture, "arm64")
        XCTAssertEqual(result.slices.first?.fileOffset, 0x1000)
    }

    func testRejectsNonzeroFAT64ReservedField() async {
        var bytes = fat64()
        bytes[36] = 1
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: bytes)
            XCTFail("Expected nonzero FAT64 reserved field rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("reserved")) }
    }

    func testRejectsBuildVersionToolCountMismatch() async {
        var bytes = thin64()
        put32(0x32, at: 32, in: &bytes)
        put32(1, at: 52, in: &bytes) // ntools=1 but cmdsize only contains the fixed header
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: bytes)
            XCTFail("Expected malformed LC_BUILD_VERSION tool table")
        } catch { XCTAssertTrue(error.localizedDescription.contains("tool table")) }
    }

    func testRejectsLoadCommandCountAndSizeDisagreement() async {
        var bytes = thin64()
        put32(0, at: 16, in: &bytes) // ncmds=0 while sizeofcmds remains 24
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: bytes)
            XCTFail("Expected ncmds/sizeofcmds disagreement")
        } catch { XCTAssertTrue(error.localizedDescription.contains("do not agree")) }
    }


    func testRejectsSymbolTableOutsideMachOSlice() async {
        var data = thin64()
        put32(0x2, at: 32, in: &data)       // LC_SYMTAB
        put32(24, at: 36, in: &data)
        put32(0x100, at: 40, in: &data)     // symoff
        put32(1, at: 44, in: &data)        // nsyms
        put32(0x1f0, at: 48, in: &data)     // stroff
        put32(0x40, at: 52, in: &data)     // strsize
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: data)
            XCTFail("Expected symbol/string table range rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("symbol") || error.localizedDescription.contains("string table")) }
    }

    func testRejectsExportTrieOutsideMachOSlice() async {
        var data = Data(repeating: 0, count: 48)
        put32(0xfeedfacf, at: 0, in: &data); put32(0x0100000c, at: 4, in: &data)
        put32(6, at: 12, in: &data); put32(1, at: 16, in: &data); put32(16, at: 20, in: &data)
        put32(0x80000033, at: 32, in: &data); put32(16, at: 36, in: &data)
        put32(0x100, at: 40, in: &data); put32(8, at: 44, in: &data)
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: data)
            XCTFail("Expected export trie range rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("export trie")) }
    }

    func testParsesSegmentSectionAndVMFileMapping() async throws {
        let result = try await DefaultMachOSliceAnalyzer().analyze(data: thin64WithSegment())
        XCTAssertEqual(result.slices.first?.segments, ["__TEXT"])
        XCTAssertEqual(result.slices.first?.sectionNames, ["__TEXT,__text"])
        XCTAssertEqual(result.slices.first?.sectionCount, 1)
    }

    func testParses32BitSegmentAndSectionMapping() async throws {
        let result = try await DefaultMachOSliceAnalyzer().analyze(data: thin32WithSegment())
        XCTAssertEqual(result.slices.first?.segments, ["__TEXT"])
        XCTAssertEqual(result.slices.first?.sectionNames, ["__TEXT,__text"])
    }

    func testRejectsSegmentFileRangeOutsideSlice() async {
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: thin64WithSegment(segmentFileOffset: 0x1f0, segmentFileSize: 0x40))
            XCTFail("Expected segment file range rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("segment file range")) }
    }

    func testRejectsSegmentFilesizeLargerThanVmsize() async {
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: thin64WithSegment(segmentFileSize: 0x100, segmentVMSize: 0x80))
            XCTFail("Expected filesize/vmsize rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("filesize exceeds vmsize")) }
    }

    func testRejectsSectionOutsideContainingSegmentVMRange() async {
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: thin64WithSegment(sectionAddress: 0x3000))
            XCTFail("Expected section VM range rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("section VM range")) }
    }

    func testRejectsSectionFileRangeOutsideContainingSegment() async {
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: thin64WithSegment(sectionFileOffset: 0x180))
            XCTFail("Expected section file range rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("section file range")) }
    }

    func testRejectsSectionWithMismatchedSegmentName() async {
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: thin64WithSegment(sectionSegmentName: "__DATA"))
            XCTFail("Expected section/segment identity rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("section segment name")) }
    }

    func testRejectsOverlappingSegmentVMAndFileRanges() async {
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: thin64WithTwoSegments())
            XCTFail("Expected overlapping segment ranges rejection")
        } catch { XCTAssertTrue(error.localizedDescription.contains("segment VM ranges overlap") || error.localizedDescription.contains("segment file ranges overlap")) }
    }

    func testRejectsInvalidSegmentProtectionRelationship() async {
        do {
            _ = try await DefaultMachOSliceAnalyzer().analyze(data: thin64WithSegment(initialProtection: 7, maximumProtection: 5))
            XCTFail("Expected invalid protection relationship")
        } catch { XCTAssertTrue(error.localizedDescription.contains("protection")) }
    }

    private func thin32WithSegment() -> Data {
        var data = Data(repeating: 0, count: 0x200)
        let commandSize: UInt32 = 124
        let magic: [UInt8] = [0xce, 0xfa, 0xed, 0xfe]
        data.replaceSubrange(0..<4, with: magic)
        put32(12, at: 4, in: &data); put32(9, at: 8, in: &data)
        put32(2, at: 12, in: &data); put32(1, at: 16, in: &data); put32(commandSize, at: 20, in: &data)
        put32(1, at: 28, in: &data); put32(commandSize, at: 32, in: &data)
        putFixedString("__TEXT", at: 36, in: &data)
        put32(0x1000, at: 52, in: &data); put32(0x1000, at: 56, in: &data)
        put32(0x100, at: 60, in: &data); put32(0x80, at: 64, in: &data)
        put32(7, at: 68, in: &data); put32(5, at: 72, in: &data); put32(1, at: 76, in: &data)
        putFixedString("__text", at: 84, in: &data); putFixedString("__TEXT", at: 100, in: &data)
        put32(0x1000, at: 116, in: &data); put32(0x20, at: 120, in: &data)
        put32(0x100, at: 124, in: &data); put32(2, at: 128, in: &data)
        return data
    }

    private func thin64WithSegment(segmentFileOffset: UInt64 = 0x100, segmentFileSize: UInt64 = 0x80,
                                   segmentVMSize: UInt64 = 0x1000, sectionAddress: UInt64 = 0x1000,
                                   sectionFileOffset: UInt64 = 0x100, sectionSegmentName: String = "__TEXT",
                                   initialProtection: UInt32 = 5, maximumProtection: UInt32 = 7) -> Data {
        let commandSize = 72 + 80
        var data = Data(repeating: 0, count: 0x200)
        put32(0xfeedfacf, at: 0, in: &data)
        put32(0x0100000c, at: 4, in: &data); put32(0, at: 8, in: &data)
        put32(6, at: 12, in: &data); put32(1, at: 16, in: &data)
        put32(UInt32(commandSize), at: 20, in: &data)
        put32(0x19, at: 32, in: &data); put32(UInt32(commandSize), at: 36, in: &data)
        putFixedString("__TEXT", at: 40, in: &data)
        put64LE(0x1000, at: 56, in: &data); put64LE(segmentVMSize, at: 64, in: &data)
        put64LE(segmentFileOffset, at: 72, in: &data); put64LE(segmentFileSize, at: 80, in: &data)
        put32(maximumProtection, at: 88, in: &data); put32(initialProtection, at: 92, in: &data)
        put32(1, at: 96, in: &data)
        putFixedString("__text", at: 104, in: &data); putFixedString(sectionSegmentName, at: 120, in: &data)
        put64LE(sectionAddress, at: 136, in: &data); put64LE(0x20, at: 144, in: &data)
        put32(UInt32(sectionFileOffset), at: 152, in: &data); put32(2, at: 156, in: &data)
        return data
    }

    private func thin64WithTwoSegments() -> Data {
        var data = Data(repeating: 0, count: 0x300)
        put32(0xfeedfacf, at: 0, in: &data); put32(0x0100000c, at: 4, in: &data)
        put32(6, at: 12, in: &data); put32(2, at: 16, in: &data); put32(144, at: 20, in: &data)
        for base in [32, 104] {
            put32(0x19, at: base, in: &data); put32(72, at: base + 4, in: &data)
            putFixedString(base == 32 ? "__TEXT" : "__DATA", at: base + 8, in: &data)
            put64LE(0x1000, at: base + 24, in: &data); put64LE(0x1000, at: base + 32, in: &data)
            put64LE(base == 32 ? 0x100 : 0x180, at: base + 40, in: &data)
            put64LE(0x80, at: base + 48, in: &data); put32(7, at: base + 56, in: &data)
            put32(5, at: base + 60, in: &data)
        }
        return data
    }

    private func putFixedString(_ value: String, at offset: Int, in data: inout Data) {
        let bytes = Array(value.utf8.prefix(16))
        data.replaceSubrange(offset..<(offset + bytes.count), with: bytes)
    }

    private func put64LE(_ value: UInt64, at offset: Int, in data: inout Data) {
        let bytes = (0..<8).map { UInt8((value >> ($0 * 8)) & 0xff) }
        data.replaceSubrange(offset..<(offset + 8), with: bytes)
    }

    private func thin64(cpu: UInt32 = 0x0100000c, subtype: UInt32 = 0,
                        commandSize: UInt32 = 24, sizeofcmds: UInt32 = 24,
                        ncmds: UInt32 = 1) -> Data {
        var data = Data(repeating: 0, count: 32 + Int(sizeofcmds))
        put32(0xfeedfacf, at: 0, in: &data)
        put32(cpu, at: 4, in: &data); put32(subtype, at: 8, in: &data)
        put32(6, at: 12, in: &data); put32(ncmds, at: 16, in: &data)
        put32(sizeofcmds, at: 20, in: &data)
        if sizeofcmds >= 8 {
            put32(0x1b, at: 32, in: &data); put32(commandSize, at: 36, in: &data)
        }
        return data
    }

    private func fat32(offset: UInt32 = 0x1000, cpu: UInt32 = 0x0100000c) -> Data {
        let thin = thin64(cpu: 0x0100000c)
        var data = Data(repeating: 0, count: Int(offset) + thin.count)
        put32(0xcafebabe, at: 0, in: &data, bigEndian: true)
        put32(1, at: 4, in: &data, bigEndian: true)
        put32(cpu, at: 8, in: &data, bigEndian: true)
        put32(0, at: 12, in: &data, bigEndian: true)
        put32(offset, at: 16, in: &data, bigEndian: true)
        put32(UInt32(thin.count), at: 20, in: &data, bigEndian: true)
        put32(12, at: 24, in: &data, bigEndian: true)
        data.replaceSubrange(Int(offset)..<(Int(offset) + thin.count), with: thin)
        return data
    }

    private func thin32(bigEndian: Bool) -> Data {
        var data = Data(repeating: 0, count: 28)
        let magic: [UInt8] = bigEndian ? [0xfe, 0xed, 0xfa, 0xce] : [0xce, 0xfa, 0xed, 0xfe]
        data.replaceSubrange(0..<4, with: magic)
        put32(12, at: 4, in: &data, bigEndian: bigEndian)
        put32(9, at: 8, in: &data, bigEndian: bigEndian)
        put32(2, at: 12, in: &data, bigEndian: bigEndian)
        put32(0, at: 16, in: &data, bigEndian: bigEndian)
        put32(0, at: 20, in: &data, bigEndian: bigEndian)
        put32(0, at: 24, in: &data, bigEndian: bigEndian)
        return data
    }

    private func fat64() -> Data {
        let thin = thin64()
        var data = Data(repeating: 0, count: 0x1000 + thin.count)
        put32(0xcafebabf, at: 0, in: &data, bigEndian: true)
        put32(1, at: 4, in: &data, bigEndian: true)
        put32(0x0100000c, at: 8, in: &data, bigEndian: true)
        put32(0, at: 12, in: &data, bigEndian: true)
        put64(0x1000, at: 16, in: &data)
        put64(UInt64(thin.count), at: 24, in: &data)
        put32(12, at: 32, in: &data, bigEndian: true)
        put32(0, at: 36, in: &data, bigEndian: true)
        data.replaceSubrange(0x1000..<(0x1000 + thin.count), with: thin)
        return data
    }

    private func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
        let bytes = (0..<8).map { UInt8((value >> ((7 - $0) * 8)) & 0xff) }
        data.replaceSubrange(offset..<(offset + 8), with: bytes)
    }

    private func put32(_ value: UInt32, at offset: Int, in data: inout Data, bigEndian: Bool = false) {
        let bytes: [UInt8]
        if bigEndian {
            bytes = [UInt8((value >> 24) & 0xff), UInt8((value >> 16) & 0xff), UInt8((value >> 8) & 0xff), UInt8(value & 0xff)]
        } else {
            bytes = [UInt8(value & 0xff), UInt8((value >> 8) & 0xff), UInt8((value >> 16) & 0xff), UInt8((value >> 24) & 0xff)]
        }
        data.replaceSubrange(offset..<(offset + 4), with: bytes)
    }
}
