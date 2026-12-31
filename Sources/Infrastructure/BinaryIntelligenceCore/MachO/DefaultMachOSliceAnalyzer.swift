import Foundation

/// Bounds-checked, read-only Mach-O slice parser. It consumes immutable Data and never reopens paths.
public struct DefaultMachOSliceAnalyzer: MachOSliceAnalyzing, Sendable {
    public let maximumSlices: Int
    public let maximumLoadCommands: Int
    public init(maximumSlices: Int = 128, maximumLoadCommands: Int = 65_536) {
        self.maximumSlices = min(Int(UInt32.max), max(1, maximumSlices))
        self.maximumLoadCommands = min(Int(UInt32.max), max(1, maximumLoadCommands))
    }

    public func analyze(data: Data) async throws -> MachOSliceAnalysisSummary {
        var parser = MachOByteParser(data: data, maximumSlices: maximumSlices,
                                     maximumLoadCommands: maximumLoadCommands)
        return try parser.parse()
    }
}

private struct MachOByteParser {
    let data: Data
    let maximumSlices: Int
    let maximumLoadCommands: Int
    var diagnostics: [String] = []

    private struct FATEntry {
        let cpuType: UInt32
        let cpuSubtype: UInt32
        let offset: UInt64
        let size: UInt64
        let alignmentExponent: UInt32
    }

    private struct SegmentRange {
        let name: String
        let vmStart: UInt64
        let vmEnd: UInt64
        let fileStart: UInt64
        let fileEnd: UInt64
    }

    mutating func parse() throws -> MachOSliceAnalysisSummary {
        guard data.count >= 4 else { throw MachOParseError.truncated("magic") }
        let magic = Array(data.prefix(4))
        var entries: [FATEntry] = []
        if let fat = fatDescriptor(magic) {
            guard data.count >= 8 else { throw MachOParseError.truncated("FAT header") }
            let count = try u32(4, little: fat.little)
            guard count > 0, count <= UInt32(maximumSlices) else {
                throw MachOParseError.invalid("FAT slice count exceeds configured limit or is zero")
            }
            let entrySize: UInt64 = fat.is64 ? 32 : 20
            let tableEnd = UInt64(8) + UInt64(count) * entrySize
            guard tableEnd <= UInt64(data.count) else { throw MachOParseError.truncated("FAT architecture table") }

            var identities = Set<String>()
            for index in 0..<UInt64(count) {
                let base = 8 + index * entrySize
                let cpu = try u32(base, little: fat.little)
                let subtype = try u32(base + 4, little: fat.little)
                let offset = fat.is64 ? try u64(base + 8, little: fat.little) : UInt64(try u32(base + 8, little: fat.little))
                let size = fat.is64 ? try u64(base + 16, little: fat.little) : UInt64(try u32(base + 12, little: fat.little))
                let alignment = try u32(base + (fat.is64 ? 24 : 16), little: fat.little)
                if fat.is64 {
                    let reserved = try u32(base + 28, little: fat.little)
                    guard reserved == 0 else { throw MachOParseError.invalid("FAT64 reserved field must be zero") }
                }
                let maxExponent: UInt32 = fat.is64 ? 63 : 31
                guard alignment <= maxExponent else { throw MachOParseError.invalid("FAT alignment exponent is out of range") }
                let alignmentValue = UInt64(1) << alignment
                guard offset % alignmentValue == 0 else { throw MachOParseError.invalid("FAT slice offset violates declared alignment") }
                guard size > 0, offset >= tableEnd, offset <= UInt64(data.count), size <= UInt64(data.count) - offset else {
                    throw MachOParseError.invalid("FAT slice range overlaps architecture table or exceeds file bounds")
                }
                let identity = "\(cpu):\(subtype)"
                guard identities.insert(identity).inserted else {
                    throw MachOParseError.invalid("FAT contains duplicate CPU type/subtype entry")
                }
                entries.append(FATEntry(cpuType: cpu, cpuSubtype: subtype, offset: offset,
                                        size: size, alignmentExponent: alignment))
            }
        } else if isThinMagic(magic) {
            entries = [FATEntry(cpuType: 0, cpuSubtype: 0, offset: 0, size: UInt64(data.count), alignmentExponent: 0)]
        } else {
            throw MachOParseError.invalid("unsupported Mach-O/FAT magic")
        }

        let sortedEntries = entries.sorted { $0.offset < $1.offset }
        if sortedEntries.count > 1 {
            for index in 1..<sortedEntries.count {
                let previous = sortedEntries[index - 1]
                let previousEnd = previous.offset + previous.size // range was checked against file size above
                guard previousEnd <= sortedEntries[index].offset else { throw MachOParseError.invalid("FAT slices overlap") }
            }
        }

        var slices: [MachOSliceDescriptor] = []
        slices.reserveCapacity(entries.count)
        for entry in entries {
            let slice = try parseSlice(offset: entry.offset, size: entry.size)
            if fatDescriptor(magic) != nil {
                guard slice.cpuType == entry.cpuType && slice.cpuSubtype == entry.cpuSubtype else {
                    throw MachOParseError.invalid("FAT architecture entry does not match embedded Mach-O CPU type/subtype")
                }
            }
            slices.append(slice)
        }
        let archs = slices.map { $0.architecture }
        return MachOSliceAnalysisSummary(sliceCount: slices.count, architectures: archs,
            isUniversal: slices.count > 1, diagnostics: diagnostics + slices.flatMap(\.diagnostics), slices: slices)
    }

    private func parseSlice(offset: UInt64, size: UInt64) throws -> MachOSliceDescriptor {
        guard size >= 28 else { throw MachOParseError.truncated("Mach-O header") }
        let magic = try bytes(offset, 4)
        let little: Bool, is64: Bool
        switch magic {
        case [0xce,0xfa,0xed,0xfe]: little = true; is64 = false
        case [0xfe,0xed,0xfa,0xce]: little = false; is64 = false
        case [0xcf,0xfa,0xed,0xfe]: little = true; is64 = true
        case [0xfe,0xed,0xfa,0xcf]: little = false; is64 = true
        default: throw MachOParseError.invalid("FAT entry does not contain a thin Mach-O header")
        }
        let headerSize: UInt64 = is64 ? 32 : 28
        guard size >= headerSize else { throw MachOParseError.truncated("Mach-O header") }
        let cpu = try u32(offset + 4, little: little)
        let subtype = try u32(offset + 8, little: little)
        let fileType = try u32(offset + 12, little: little)
        let commandCount = try u32(offset + 16, little: little)
        let commandBytes = UInt64(try u32(offset + 20, little: little))
        guard commandCount <= UInt32(maximumLoadCommands), commandBytes <= size - headerSize else {
            throw MachOParseError.invalid("load-command count/size exceeds slice bounds")
        }
        let commandAlignment: UInt64 = is64 ? 8 : 4
        guard commandBytes % commandAlignment == 0 else {
            throw MachOParseError.invalid("sizeofcmds violates Mach-O load-command alignment")
        }
        guard UInt64(commandCount) <= commandBytes / 8 else {
            throw MachOParseError.invalid("ncmds cannot fit inside sizeofcmds")
        }
        if is64 {
            let reserved = try u32(offset + 28, little: little)
            guard reserved == 0 else { throw MachOParseError.invalid("mach_header_64 reserved field must be zero") }
        }
        var cursor = offset + headerSize
        let commandEnd = cursor + commandBytes
        var uuid: String?, platform: UInt32?, minOS: UInt32?, sdk: UInt32?
        var dependencies: [String] = [], dylibDependencies: [MachODylibDependency] = [], rpaths: [String] = [], installName: String?
        var dylibTimestamp: UInt32?, dylibCurrentVersion: UInt32?, dylibCompatibilityVersion: UInt32?, sourceVersion: UInt64?
        var segments: [String] = [], sectionNames: [String] = [], sections = 0
        var segmentRanges: [SegmentRange] = []
        var symbolCount: UInt32?, hasExportsTrie = false, hasChainedFixups = false
        var symbolTable: (symbolOffset: UInt64, count: UInt64, stringOffset: UInt64, stringSize: UInt64)?
        var linkEditRanges: [(offset: UInt64, size: UInt64, label: String)] = []
        var exportTrieRange: (offset: UInt64, size: UInt64)?
        var hasDyldInfoCommand = false
        let sliceDiagnostics: [String] = []
        for _ in 0..<commandCount {
            guard cursor <= commandEnd, commandEnd - cursor >= 8 else { throw MachOParseError.truncated("load command header at \(cursor), end \(commandEnd), remaining \(commandEnd >= cursor ? commandEnd - cursor : 0)") }
            let cmd = try u32(cursor, little: little)
            let cmdSize = UInt64(try u32(cursor + 4, little: little))
            guard cmdSize >= 8, cmdSize <= commandEnd - cursor else { throw MachOParseError.invalid("load command size out of bounds") }
            guard cmdSize % commandAlignment == 0 else {
                throw MachOParseError.invalid("load command cmdsize violates architecture alignment")
            }
            let base = cursor
            switch cmd {
            case 0x1b: // LC_UUID
                guard cmdSize == 24 else { throw MachOParseError.invalid("LC_UUID must be exactly 24 bytes") }
                let raw = try bytes(base + 8, 16); uuid = uuidString(raw)
            case 0x32: // LC_BUILD_VERSION
                guard cmdSize >= 24 else { throw MachOParseError.invalid("LC_BUILD_VERSION size") }
                let toolCount = UInt64(try u32(base + 20, little: little))
                guard toolCount <= (cmdSize - 24) / 8, 24 + toolCount * 8 == cmdSize else {
                    throw MachOParseError.invalid("LC_BUILD_VERSION tool table does not match cmdsize")
                }
                platform = try u32(base + 8, little: little); minOS = try u32(base + 12, little: little); sdk = try u32(base + 16, little: little)
            case 0x24, 0x25, 0x2f, 0x30: // LC_VERSION_MIN_*
                guard cmdSize == 16 else { throw MachOParseError.invalid("LC_VERSION_MIN must be exactly 16 bytes") }
                platform = [0x24: 1, 0x25: 2, 0x2f: 3, 0x30: 4][cmd]
                minOS = try u32(base + 8, little: little); sdk = try u32(base + 12, little: little)
            case 0xd, 0xc, 0x18, 0x1f, 0x20, 0x80000018, 0x8000001f, 0x80000023:
                // LC_ID_DYLIB is not part of the dependency ordinal table. Every load command
                // below is recorded in command order because two-level bind ordinals index it.
                guard cmdSize >= 24 else { throw MachOParseError.invalid("dylib command size") }
                let nameOffset = UInt64(try u32(base + 8, little: little))
                let name = try commandString(commandBase: base, commandSize: cmdSize, stringOffset: nameOffset, minimumOffset: 24)
                if cmd == 0xd {
                    installName = name
                    dylibTimestamp = try u32(base + 12, little: little)
                    dylibCurrentVersion = try u32(base + 16, little: little)
                    dylibCompatibilityVersion = try u32(base + 20, little: little)
                } else {
                    dependencies.append(name)
                    let kind: MachODylibDependencyKind
                    switch cmd {
                    case 0x18, 0x80000018: kind = .weak
                    case 0x1f, 0x8000001f: kind = .reexport
                    case 0x80000023: kind = .upward
                    case 0x20: kind = .lazy
                    default: kind = .regular
                    }
                    dylibDependencies.append(.init(ordinal: UInt32(dylibDependencies.count + 1), installName: name,
                        kind: kind, timestamp: try u32(base + 12, little: little),
                        currentVersion: try u32(base + 16, little: little),
                        compatibilityVersion: try u32(base + 20, little: little)))
                }
            case 0x1c: // LC_RPATH
                guard cmdSize >= 12 else { throw MachOParseError.invalid("LC_RPATH size") }
                let stringOffset = UInt64(try u32(base + 8, little: little))
                rpaths.append(try commandString(commandBase: base, commandSize: cmdSize, stringOffset: stringOffset, minimumOffset: 12))
            case 0x2: // LC_SYMTAB
                guard cmdSize == 24 else { throw MachOParseError.invalid("LC_SYMTAB must be exactly 24 bytes") }
                let symoff = UInt64(try u32(base + 8, little: little))
                let nsyms = UInt64(try u32(base + 12, little: little))
                let stroff = UInt64(try u32(base + 16, little: little))
                let strsize = UInt64(try u32(base + 20, little: little))
                guard symbolTable == nil else { throw MachOParseError.invalid("duplicate LC_SYMTAB") }
                symbolCount = UInt32(nsyms)
                symbolTable = (symoff, nsyms, stroff, strsize)
                let nlistSize: UInt64 = is64 ? 16 : 12
                let (symbolBytes, symbolOverflow) = nsyms.multipliedReportingOverflow(by: nlistSize)
                guard !symbolOverflow else { throw MachOParseError.invalid("symbol table size overflow") }
                linkEditRanges.append((symoff, symbolBytes, "symbol table"))
                linkEditRanges.append((stroff, strsize, "symbol string table"))
            case 0xb: // LC_DYSYMTAB
                guard cmdSize == 80 else { throw MachOParseError.invalid("LC_DYSYMTAB must be exactly 80 bytes") }
                let fields: [(Int, String)] = [(32,"table of contents"),(40,"module table"),(48,"external reference table"),(56,"indirect symbol table"),(64,"external relocation table"),(72,"local relocation table")]
                let widths: [Int: UInt64] = [32: 8, 40: is64 ? 56 : 52, 48: 4, 56: 4, 64: 8, 72: 8]
                for (field, label) in fields {
                    let off = UInt64(try u32(base + UInt64(field), little: little))
                    let count = UInt64(try u32(base + UInt64(field + 4), little: little))
                    let (byteCount, overflow) = count.multipliedReportingOverflow(by: widths[field]!)
                    guard !overflow else { throw MachOParseError.invalid("\(label) size overflow") }
                    linkEditRanges.append((off, byteCount, label))
                }
            case 0x22, 0x80000022: // LC_DYLD_INFO(_ONLY)
                guard cmdSize == 48, !hasDyldInfoCommand else { throw MachOParseError.invalid("LC_DYLD_INFO size or duplicate command") }
                hasDyldInfoCommand = true
                let streams: [(Int, String)] = [(8,"rebase opcodes"),(16,"bind opcodes"),(24,"weak bind opcodes"),(32,"lazy bind opcodes"),(40,"export trie")]
                for (field, label) in streams {
                    let off = UInt64(try u32(base + UInt64(field), little: little))
                    let count = UInt64(try u32(base + UInt64(field + 4), little: little))
                    linkEditRanges.append((off, count, label))
                    if label == "export trie", count > 0 {
                        guard exportTrieRange == nil else { throw MachOParseError.invalid("export trie is specified by multiple load commands") }
                        exportTrieRange = (off, count); hasExportsTrie = true
                    }
                }
            case 0x80000033: // LC_DYLD_EXPORTS_TRIE
                guard cmdSize == 16 else { throw MachOParseError.invalid("LC_DYLD_EXPORTS_TRIE must be exactly 16 bytes") }
                let off = UInt64(try u32(base + 8, little: little)); let count = UInt64(try u32(base + 12, little: little))
                guard exportTrieRange == nil || count == 0 else { throw MachOParseError.invalid("export trie is specified by multiple load commands") }
                hasExportsTrie = count > 0
                if count > 0 { exportTrieRange = (off, count) }
                linkEditRanges.append((off, count, "export trie"))
            case 0x80000034: // LC_DYLD_CHAINED_FIXUPS
                guard cmdSize == 16 else { throw MachOParseError.invalid("LC_DYLD_CHAINED_FIXUPS must be exactly 16 bytes") }
                let off = UInt64(try u32(base + 8, little: little)); let count = UInt64(try u32(base + 12, little: little))
                linkEditRanges.append((off, count, "chained fixups"))
                hasChainedFixups = true
            case 0x19, 0x1: // LC_SEGMENT_64 / LC_SEGMENT
                let is64Segment = cmd == 0x19
                guard is64Segment == is64 else {
                    throw MachOParseError.invalid("segment command width does not match Mach-O header width")
                }
                let minimum: UInt64 = is64Segment ? 72 : 56
                guard cmdSize >= minimum else { throw MachOParseError.invalid("LC_SEGMENT size") }
                let segmentName = try fixedString(base + 8, length: 16)
                let vmAddress = is64Segment ? try u64(base + 24, little: little) : UInt64(try u32(base + 24, little: little))
                let vmSize = is64Segment ? try u64(base + 32, little: little) : UInt64(try u32(base + 28, little: little))
                let fileStart = is64Segment ? try u64(base + 40, little: little) : UInt64(try u32(base + 32, little: little))
                let fileSize = is64Segment ? try u64(base + 48, little: little) : UInt64(try u32(base + 36, little: little))
                let maxProtection = try u32(base + (is64Segment ? 56 : 40), little: little)
                let initialProtection = try u32(base + (is64Segment ? 60 : 44), little: little)
                let nsects = try u32(base + (is64Segment ? 64 : 48), little: little)
                let sectionSize: UInt64 = is64Segment ? 80 : 68
                guard UInt64(nsects) <= (cmdSize - minimum) / sectionSize,
                      minimum + UInt64(nsects) * sectionSize == cmdSize else {
                    throw MachOParseError.invalid("segment section table size does not match cmdsize")
                }
                guard fileStart <= size, fileSize <= size - fileStart else {
                    throw MachOParseError.invalid("segment file range exceeds Mach-O slice bounds")
                }
                let (vmEnd, vmOverflow) = vmAddress.addingReportingOverflow(vmSize)
                let (fileEnd, fileOverflow) = fileStart.addingReportingOverflow(fileSize)
                guard !vmOverflow, !fileOverflow else {
                    throw MachOParseError.invalid("segment VM/file range arithmetic overflow")
                }
                guard (initialProtection & ~UInt32(0x7)) == 0,
                      (maxProtection & ~UInt32(0x7)) == 0,
                      (initialProtection & ~maxProtection) == 0 else {
                    throw MachOParseError.invalid("segment VM protection bits or initial/max protection relationship is invalid")
                }
                let isObjectFile = fileType == 1 // MH_OBJECT may contain non-allocatable file-only segments.
                let isNonMappedFileSegment = vmSize == 0 && initialProtection == 0
                if !isObjectFile && fileSize > vmSize && !isNonMappedFileSegment {
                    throw MachOParseError.invalid("segment filesize exceeds vmsize")
                }
                segments.append(segmentName)
                segmentRanges.append(SegmentRange(name: segmentName, vmStart: vmAddress, vmEnd: vmEnd,
                                                  fileStart: fileStart, fileEnd: fileEnd))
                sections += Int(nsects)
                let zeroFillTypes: Set<UInt32> = [0x1, 0xC, 0x12] // S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL
                if fileType != 0x9 && fileType != 0xA { // MH_DYLIB_STUB / MH_DSYM have special section semantics.
                    for sectionIndex in 0..<nsects {
                        let sectionOffset = base + minimum + UInt64(sectionIndex) * sectionSize
                        let sectionName = try fixedString(sectionOffset, length: 16)
                        let sectionSegmentName = try fixedString(sectionOffset + 16, length: 16)
                        guard sectionSegmentName == segmentName else {
                            throw MachOParseError.invalid("section segment name does not match containing segment")
                        }
                        let address = is64Segment ? try u64(sectionOffset + 32, little: little) : UInt64(try u32(sectionOffset + 32, little: little))
                        let sectionByteSize = is64Segment ? try u64(sectionOffset + 40, little: little) : UInt64(try u32(sectionOffset + 36, little: little))
                        let sectionFileOffset = UInt64(try u32(sectionOffset + (is64Segment ? 48 : 40), little: little))
                        let alignment = try u32(sectionOffset + (is64Segment ? 52 : 44), little: little)
                        let relocationOffset = UInt64(try u32(sectionOffset + (is64Segment ? 56 : 48), little: little))
                        let relocationCount = UInt64(try u32(sectionOffset + (is64Segment ? 60 : 52), little: little))
                        let flags = try u32(sectionOffset + (is64Segment ? 64 : 56), little: little)
                        let sectionType = flags & 0xff
                        guard alignment <= (is64Segment ? 63 : 31) else {
                            throw MachOParseError.invalid("section alignment exponent is out of range")
                        }
                        let alignmentValue = UInt64(1) << alignment
                        guard address % alignmentValue == 0 else {
                            throw MachOParseError.invalid("section address violates declared alignment")
                        }
                        let (sectionVMEnd, sectionVMOverflow) = address.addingReportingOverflow(sectionByteSize)
                        guard !sectionVMOverflow else { throw MachOParseError.invalid("section VM range arithmetic overflow") }
                        if !isObjectFile {
                            guard address >= vmAddress, sectionVMEnd <= vmEnd else {
                                throw MachOParseError.invalid("section VM range is outside containing segment")
                            }
                        }
                        if !zeroFillTypes.contains(sectionType) {
                            let (sectionFileEnd, sectionFileOverflow) = sectionFileOffset.addingReportingOverflow(sectionByteSize)
                            guard !sectionFileOverflow, sectionFileEnd <= size,
                                  sectionFileOffset >= fileStart, sectionFileEnd <= fileEnd else {
                                throw MachOParseError.invalid("section file range is outside containing segment or slice")
                            }
                        }
                        let (relocationBytes, relocationMultiplyOverflow) = relocationCount.multipliedReportingOverflow(by: 8)
                        let (relocationEnd, relocationAddOverflow) = relocationOffset.addingReportingOverflow(relocationBytes)
                        guard !relocationMultiplyOverflow, !relocationAddOverflow,
                              relocationOffset <= size, relocationEnd <= size else {
                            throw MachOParseError.invalid("section relocation table exceeds Mach-O slice bounds")
                        }
                        sectionNames.append("\(sectionSegmentName),\(sectionName)")
                    }
                } else {
                    for sectionIndex in 0..<nsects {
                        let sectionOffset = base + minimum + UInt64(sectionIndex) * sectionSize
                        let sectionName = try fixedString(sectionOffset, length: 16)
                        let sectionSegmentName = try fixedString(sectionOffset + 16, length: 16)
                        sectionNames.append("\(sectionSegmentName),\(sectionName)")
                    }
                }
            case 0x2a: // LC_SOURCE_VERSION
                guard cmdSize == 16 else { throw MachOParseError.invalid("LC_SOURCE_VERSION must be exactly 16 bytes") }
                sourceVersion = try u64(base + 8, little: little)
            default: break
            }
            cursor += cmdSize
        }
        guard cursor == commandEnd else { throw MachOParseError.invalid("load-command count and sizeofcmds do not agree") }
        // LINKEDIT payload offsets are slice-relative file offsets. Validate arithmetic,
        // file bounds and (when present) containment in the __LINKEDIT segment.
        let linkEditSegment = segmentRanges.first { $0.name == "__LINKEDIT" }
        for range in linkEditRanges {
            let (end, overflow) = range.offset.addingReportingOverflow(range.size)
            guard !overflow, range.offset <= size, end <= size else {
                throw MachOParseError.invalid("\(range.label) exceeds Mach-O slice bounds")
            }
            if range.size > 0, let linkEditSegment {
                guard range.offset >= linkEditSegment.fileStart, end <= linkEditSegment.fileEnd else {
                    throw MachOParseError.invalid("\(range.label) is outside __LINKEDIT file range")
                }
            }
        }
        if !linkEditRanges.isEmpty && linkEditSegment == nil && fileType != 1 {
            throw MachOParseError.invalid("LINKEDIT payloads exist without a __LINKEDIT segment")
        }
        if let table = symbolTable {
            let nlistSize: UInt64 = is64 ? 16 : 12
            let symbolBytes = table.count * nlistSize
            guard table.count <= 10_000_000 else { throw MachOParseError.invalid("symbol count exceeds parser safety limit") }
            for index in 0..<table.count {
                let entry = offset + table.symbolOffset + index * nlistSize
                let stringIndex = UInt64(try u32(entry, little: little))
                guard stringIndex < table.stringSize || (stringIndex == 0 && table.stringSize == 0) else {
                    throw MachOParseError.invalid("symbol string index is outside string table")
                }
                if stringIndex > 0 {
                    let start = offset + table.stringOffset + stringIndex
                    let limit = offset + table.stringOffset + table.stringSize
                    var p = start; var terminated = false
                    while p < limit { if try u8(p) == 0 { terminated = true; break }; p += 1 }
                    guard terminated else { throw MachOParseError.invalid("symbol name is not NUL-terminated inside string table") }
                }
            }
            _ = symbolBytes
        }
        // Export trie and bind opcode semantics are decoded by MachOLinkEditEvidenceAnalyzer,
        // which owns the complete dyld grammar. This structural pass deliberately avoids a
        // second, divergent decoder; it validates all referenced payload ranges above.
        if fileType != 1 { // MH_OBJECT is relocatable and may legitimately use overlapping zero-based segment layouts.
            for first in segmentRanges.indices {
                for second in segmentRanges.indices where second > first {
                    let a = segmentRanges[first], b = segmentRanges[second]
                    let vmOverlap = a.vmStart < a.vmEnd && b.vmStart < b.vmEnd && a.vmStart < b.vmEnd && b.vmStart < a.vmEnd
                    let fileOverlap = a.fileStart < a.fileEnd && b.fileStart < b.fileEnd && a.fileStart < b.fileEnd && b.fileStart < a.fileEnd
                    guard !vmOverlap else { throw MachOParseError.invalid("segment VM ranges overlap") }
                    guard !fileOverlap else { throw MachOParseError.invalid("segment file ranges overlap") }
                }
            }
        }
        return MachOSliceDescriptor(fileOffset: offset, fileSize: size,
            architecture: architectureName(cpu: cpu, subtype: subtype), cpuType: cpu, cpuSubtype: subtype, fileType: fileType, is64Bit: is64,
            uuid: uuid, platform: platform, minimumOS: minOS, sdk: sdk,
            installName: installName, dylibTimestamp: dylibTimestamp, dylibCurrentVersion: dylibCurrentVersion,
            dylibCompatibilityVersion: dylibCompatibilityVersion, sourceVersion: sourceVersion, dependencies: dependencies, dylibDependencies: dylibDependencies, rpaths: rpaths,
            segments: segments, sectionNames: sectionNames, sectionCount: sections, symbolCount: symbolCount,
            hasExportsTrie: hasExportsTrie, hasChainedFixups: hasChainedFixups,
            diagnostics: sliceDiagnostics)
    }

    private func commandString(commandBase: UInt64, commandSize: UInt64, stringOffset: UInt64, minimumOffset: UInt64) throws -> String {
        guard stringOffset >= minimumOffset, stringOffset < commandSize else { throw MachOParseError.invalid("load-command string offset") }
        let start = commandBase + stringOffset, end = commandBase + commandSize
        var bytes: [UInt8] = []; var p = start
        while p < end { let b = try u8(p); if b == 0 { return String(decoding: bytes, as: UTF8.self) }; bytes.append(b); p += 1 }
        throw MachOParseError.invalid("unterminated load-command string")
    }
    private func fixedString(_ offset: UInt64, length: Int) throws -> String {
        let raw = try bytes(offset, UInt64(length)); let prefix = raw.prefix { $0 != 0 }
        return String(decoding: prefix, as: UTF8.self)
    }
    private func bytes(_ offset: UInt64, _ count: UInt64) throws -> [UInt8] {
        guard offset <= UInt64(data.count), count <= UInt64(data.count) - offset else { throw MachOParseError.truncated("byte range") }
        return Array(data[Int(offset)..<Int(offset + count)])
    }
    private func u8(_ offset: UInt64) throws -> UInt8 { try bytes(offset, 1)[0] }
    private func u32(_ offset: UInt64, little: Bool) throws -> UInt32 {
        let b = try bytes(offset, 4)
        return little ? UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24
                      : UInt32(b[3]) | UInt32(b[2]) << 8 | UInt32(b[1]) << 16 | UInt32(b[0]) << 24
    }
    private func u64(_ offset: UInt64, little: Bool) throws -> UInt64 {
        let b = try bytes(offset, 8); var value: UInt64 = 0
        for i in 0..<8 { value |= UInt64(b[little ? i : 7-i]) << (i * 8) }; return value
    }
    private func fatDescriptor(_ m: [UInt8]) -> (little: Bool, is64: Bool)? {
        switch m { case [0xca,0xfe,0xba,0xbe]: return (false,false); case [0xbe,0xba,0xfe,0xca]: return (true,false)
        case [0xca,0xfe,0xba,0xbf]: return (false,true); case [0xbf,0xba,0xfe,0xca]: return (true,true); default: return nil }
    }
    private func isThinMagic(_ m: [UInt8]) -> Bool { [[0xce,0xfa,0xed,0xfe],[0xfe,0xed,0xfa,0xce],[0xcf,0xfa,0xed,0xfe],[0xfe,0xed,0xfa,0xcf]].contains(m) }
    private func architectureName(cpu: UInt32, subtype: UInt32) -> String {
        switch cpu {
        case 7: return "i386"
        case 0x01000007: return "x86_64"
        case 12: return (subtype & 0x00ff_ffff) == 2 ? "armv7" : "arm"
        case 0x0100000c: return (subtype & 0x00ff_ffff) == 2 ? "arm64e" : "arm64"
        default: return String(format: "cpu-%08x-sub-%08x", cpu, subtype)
        }
    }
    private func uuidString(_ b: [UInt8]) -> String {
        let h = b.map { String(format: "%02X", $0) }.joined()
        return "\(h.prefix(8))-\(h.dropFirst(8).prefix(4))-\(h.dropFirst(12).prefix(4))-\(h.dropFirst(16).prefix(4))-\(h.dropFirst(20))"
    }
}

public enum MachODylibDependencyKind: String, Codable, Equatable, Sendable {
    case regular, weak, reexport, upward, lazy
}

public struct MachODylibDependency: Codable, Equatable, Sendable {
    public let ordinal: UInt32
    public let installName: String
    public let kind: MachODylibDependencyKind
    public let timestamp: UInt32
    public let currentVersion: UInt32
    public let compatibilityVersion: UInt32
}

public struct MachOSliceDescriptor: Codable, Equatable, Sendable {
    public let fileOffset: UInt64; public let fileSize: UInt64
    public let architecture: String; public let cpuType: UInt32; public let cpuSubtype: UInt32
    public let fileType: UInt32; public let is64Bit: Bool; public let uuid: String?
    public let platform: UInt32?; public let minimumOS: UInt32?; public let sdk: UInt32?
    public let installName: String?; public let dylibTimestamp: UInt32?; public let dylibCurrentVersion: UInt32?; public let dylibCompatibilityVersion: UInt32?; public let sourceVersion: UInt64?; public let dependencies: [String]; public var dylibDependencies: [MachODylibDependency] = []; public let rpaths: [String]
    public let segments: [String]; public let sectionNames: [String]; public let sectionCount: Int; public let symbolCount: UInt32?
    public let hasExportsTrie: Bool; public let hasChainedFixups: Bool; public let diagnostics: [String]
    /// Supplied only when the input is an extracted dyld shared-cache image and the exact
    /// unslid sharedRegionStart has been read from its owning dyld_cache_header.
    public var sharedCacheUUID: String? = nil
    public var sharedCacheBaseVMAddress: UInt64? = nil

    public init(fileOffset: UInt64, fileSize: UInt64, architecture: String, cpuType: UInt32, cpuSubtype: UInt32,
        fileType: UInt32, is64Bit: Bool, uuid: String?, platform: UInt32?, minimumOS: UInt32?, sdk: UInt32?,
        installName: String?, dylibTimestamp: UInt32?, dylibCurrentVersion: UInt32?, dylibCompatibilityVersion: UInt32?,
        sourceVersion: UInt64?, dependencies: [String], dylibDependencies: [MachODylibDependency] = [], rpaths: [String],
        segments: [String], sectionNames: [String] = [], sectionCount: Int, symbolCount: UInt32?, hasExportsTrie: Bool, hasChainedFixups: Bool,
        diagnostics: [String], sharedCacheUUID: String? = nil, sharedCacheBaseVMAddress: UInt64? = nil) {
        self.fileOffset=fileOffset; self.fileSize=fileSize; self.architecture=architecture; self.cpuType=cpuType
        self.cpuSubtype=cpuSubtype; self.fileType=fileType; self.is64Bit=is64Bit; self.uuid=uuid; self.platform=platform
        self.minimumOS=minimumOS; self.sdk=sdk; self.installName=installName; self.dylibTimestamp=dylibTimestamp
        self.dylibCurrentVersion=dylibCurrentVersion; self.dylibCompatibilityVersion=dylibCompatibilityVersion
        self.sourceVersion=sourceVersion; self.dependencies=dependencies; self.dylibDependencies=dylibDependencies
        self.rpaths=rpaths; self.segments=segments; self.sectionNames=sectionNames; self.sectionCount=sectionCount; self.symbolCount=symbolCount
        self.hasExportsTrie=hasExportsTrie; self.hasChainedFixups=hasChainedFixups; self.diagnostics=diagnostics
        self.sharedCacheUUID=sharedCacheUUID; self.sharedCacheBaseVMAddress=sharedCacheBaseVMAddress
    }
}

public enum MachOParseError: Error, LocalizedError, Equatable {
    case truncated(String); case invalid(String)
    public var errorDescription: String? { switch self { case .truncated(let s): return "Mach-O 数据截断：\(s)"; case .invalid(let s): return "Mach-O 结构无效：\(s)" } }
}


public protocol MachOSliceAnalyzing: Sendable {
    func analyze(data: Data) async throws -> MachOSliceAnalysisSummary
}

public struct MachOSliceAnalysisSummary: Codable, Equatable, Sendable {
    public let sliceCount: Int
    public let architectures: [String]
    public let isUniversal: Bool
    public let diagnostics: [String]
    public let slices: [MachOSliceDescriptor]
    public init(sliceCount: Int, architectures: [String], isUniversal: Bool, diagnostics: [String], slices: [MachOSliceDescriptor]) {
        self.sliceCount=sliceCount; self.architectures=architectures; self.isUniversal=isUniversal; self.diagnostics=diagnostics; self.slices=slices
    }
}
