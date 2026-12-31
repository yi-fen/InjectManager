import Foundation

public enum MachOPointerSource: String, Codable, Sendable { case absolute, chainedRebase, chainedBind, classicBind, unresolved }
public struct MachOPointerSlotEvidence: Codable, Equatable, Sendable {
    public let slotVMAddress: UInt64
    public let slotFileOffset: UInt64?
    public let rawValue: UInt64
    public let source: MachOPointerSource
    public let pointerFormat: UInt16?
    public let targetVMAddress: UInt64?
    public let importOrdinal: UInt32?
    public let symbolName: String?
    public let libraryOrdinal: Int64?
    public let weakImport: Bool
    public let addend: Int64?
    public let isAuthenticated: Bool
    public let authenticationKey: UInt8?
    public let diversity: UInt16?
    public let addressDiversity: Bool
    public let diagnostics: [String]
}
public struct MachOChainedPointerResolutionReport: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let pointers: [MachOPointerSlotEvidence]
    public let diagnostics: [String]
}

/// Decodes on-disk chained-fixup slots without applying relocations or PAC signatures.
/// Unsupported encodings are preserved as unresolved evidence rather than guessed.
public struct MachOChainedPointerResolutionAnalyzer: Sendable {
    public let maximumFixups: Int
    public init(maximumFixups: Int = 2_000_000) { self.maximumFixups = max(1, min(maximumFixups, 5_000_000)) }

    private struct Segment { let vm: UInt64; let vmSize: UInt64; let file: UInt64; let fileSize: UInt64; let name: String }
    private struct Import { let ordinal: Int64; let weak: Bool; let name: String?; let addend: Int64 }
    private struct Command { let dataOffset: UInt32; let dataSize: UInt32 }

    public func analyze(data: Data, slice: MachOSliceDescriptor, classicBinds: [MachOBindEvidence] = []) throws -> MachOChainedPointerResolutionReport {
        let base = slice.fileOffset
        guard base <= UInt64(data.count), slice.fileSize <= UInt64(data.count) - base else { throw error("slice range outside input data") }
        let magic = try read32(data, base, true); let little = magic == 0xfeedfacf || magic == 0xfeedface
        let headerSize: UInt64 = slice.is64Bit ? 32 : 28
        let ncmds = try read32(data, base + 16, little), cmdBytes = UInt64(try read32(data, base + 20, little))
        guard ncmds <= 65_536, headerSize <= slice.fileSize, cmdBytes <= slice.fileSize - headerSize else { throw error("load command bounds") }
        var cursor = base + headerSize, commandEnd = cursor + cmdBytes, segments: [Segment] = [], fixupCommand: Command?
        for _ in 0..<ncmds {
            guard cursor <= commandEnd, commandEnd - cursor >= 8 else { throw error("truncated load command") }
            let cmd = try read32(data, cursor, little), size = UInt64(try read32(data, cursor + 4, little))
            guard size >= 8, size <= commandEnd - cursor,
                  size % (slice.is64Bit ? 8 : 4) == 0 else { throw error("invalid load command size/alignment") }
            if cmd == 0x80000034 {
                guard size == 16, fixupCommand == nil else { throw error("LC_DYLD_CHAINED_FIXUPS size or duplicate command") }
                fixupCommand = Command(dataOffset: try read32(data, cursor + 8, little), dataSize: try read32(data, cursor + 12, little))
            } else if cmd == 0x19 || cmd == 0x1 {
                let is64 = cmd == 0x19, minimum: UInt64 = is64 ? 72 : 56
                guard is64 == slice.is64Bit, size >= minimum else { throw error("segment command bitness/size mismatch") }
                let name = try fixedString(data, cursor + 8, 16)
                let vm = is64 ? try read64(data, cursor + 24, little) : UInt64(try read32(data, cursor + 24, little))
                let vs = is64 ? try read64(data, cursor + 32, little) : UInt64(try read32(data, cursor + 28, little))
                let fo = is64 ? try read64(data, cursor + 40, little) : UInt64(try read32(data, cursor + 32, little))
                let fs = is64 ? try read64(data, cursor + 48, little) : UInt64(try read32(data, cursor + 36, little))
                guard fo <= slice.fileSize, fs <= slice.fileSize - fo,
                      vm <= UInt64.max - vs else { throw error("segment file/VM range") }
                segments.append(.init(vm: vm, vmSize: vs, file: fo, fileSize: fs, name: name))
            }
            cursor += size
        }
        guard cursor == commandEnd else { throw error("load command byte count mismatch") }
        var evidence: [MachOPointerSlotEvidence] = []
        var reportDiagnostics = ["Static fixup evidence only; no dyld relocation, symbol provider lookup, shared-cache slide application, or PAC signing is performed.",
                                 "Unknown pointer formats and cache/kernel-relative encodings without their required base metadata remain explicitly unresolved."]
        if let fixupCommand {
            let blob = UInt64(fixupCommand.dataOffset), blobSize = UInt64(fixupCommand.dataSize)
            guard blob <= slice.fileSize, blobSize <= slice.fileSize - blob, blobSize >= 28 else { throw error("chained fixups payload range") }
            let p = base + blob
            let version = try read32(data, p, little), startsOff = UInt64(try read32(data, p + 4, little))
            let importsOff = UInt64(try read32(data, p + 8, little)), symbolsOff = UInt64(try read32(data, p + 12, little))
            let importCount = try read32(data, p + 16, little), importFormat = try read32(data, p + 20, little), symbolsFormat = try read32(data, p + 24, little)
            guard version == 0, startsOff >= 28, startsOff <= blobSize - 4,
                  importsOff >= 28, importsOff <= blobSize,
                  symbolsOff >= 28, symbolsOff <= blobSize,
                  importCount <= 2_000_000, symbolsFormat <= 1 else { throw error("chained fixups header fields") }
            let imports = try parseImports(data, payload: p, payloadSize: blobSize, offset: importsOff, count: importCount, format: importFormat, symbolsOffset: symbolsOff, symbolsFormat: symbolsFormat, little: little)
            if symbolsFormat == 1 {
                reportDiagnostics.append("Chained symbols use zlib compression; this build preserves import ordinals/addends but does not decompress the symbol pool, so names remain unavailable.")
            }
            let starts = p + startsOff, segmentCount = try read32(data, starts, little)
            let startsTableBytes = UInt64(segmentCount) * 4
            guard segmentCount == UInt32(segments.count), startsOff <= blobSize - 4,
                  startsTableBytes <= blobSize - startsOff - 4 else { throw error("starts-in-image segment count/table bounds") }
            var seenSegmentInfoOffsets = Set<UInt64>()
            var segmentInfoRanges: [(UInt64, UInt64)] = []
            var startsInfoEnd = 4 + startsTableBytes
            var visitedFixupSlots = Set<UInt64>()
            for segmentIndex in 0..<segmentCount {
                let infoOffset = UInt64(try read32(data, starts + 4 + UInt64(segmentIndex) * 4, little))
                if infoOffset == 0 { continue }
                guard infoOffset >= 4 + startsTableBytes, seenSegmentInfoOffsets.insert(infoOffset).inserted else {
                    throw error("starts-in-segment offset overlaps index table or duplicates another segment")
                }
                let info = starts + infoOffset
                guard infoOffset + 22 <= blobSize - startsOff else { throw error("starts-in-segment header bounds") }
                let size = UInt64(try read32(data, info, little)), pageSize = UInt64(try read16(data, info + 4, little))
                let pointerFormat = try read16(data, info + 6, little), segmentOffset = try read64(data, info + 8, little)
                let maxValidPointer = try read32(data, info + 16, little)
                let pageCount = UInt64(try read16(data, info + 20, little))
                let segment = segments[Int(segmentIndex)]
                guard size >= 22 + pageCount * 2, infoOffset + size <= blobSize - startsOff,
                      pageSize == 0x1000 || pageSize == 0x4000,
                      pageCount <= (segment.vmSize / pageSize) + (segment.vmSize % pageSize == 0 ? 0 : 1) else { throw error("starts-in-segment size/page count/page size") }
                let infoEnd = infoOffset + size
                guard !segmentInfoRanges.contains(where: { infoOffset < $0.1 && $0.0 < infoEnd }) else {
                    throw error("starts-in-segment records overlap")
                }
                segmentInfoRanges.append((infoOffset, infoEnd))
                startsInfoEnd = max(startsInfoEnd, infoEnd)
                let imageBase = segments.filter { $0.fileSize > 0 }.map(\.vm).min() ?? 0
                let (segmentStartVM, segmentStartOverflow) = imageBase.addingReportingOverflow(segmentOffset)
                guard !segmentStartOverflow, segmentStartVM == segment.vm else { throw error("segment_offset does not identify the indexed Mach-O segment") }
                let segmentDelta: UInt64 = 0
                for page in 0..<pageCount {
                    let start = try read16(data, info + 22 + page * 2, little)
                    if start == 0xFFFF { continue }
                    var chainStarts: [UInt64] = []
                    if (start & 0x8000) == 0 { chainStarts = [UInt64(start)] }
                    else {
                        var overflowIndex = UInt64(start & 0x7FFF), foundLast = false
                        let totalStartEntries = (size - 22) / 2
                        guard overflowIndex >= pageCount else { throw error("multi-start index points into page_start index table") }
                        while overflowIndex < totalStartEntries {
                            let entry = try read16(data, info + 22 + overflowIndex * 2, little)
                            chainStarts.append(UInt64(entry & 0x7FFF))
                            overflowIndex += 1
                            if (entry & 0x8000) != 0 { foundLast = true; break }
                        }
                        guard foundLast, !chainStarts.isEmpty, chainStarts.count <= 32_768 else { throw error("unterminated or oversized multi-start page chain list") }
                    }
                    for initialOffset in chainStarts {
                        let pointerWidth: UInt64 = [3, 4, 5].contains(pointerFormat) ? 4 : 8
                        let chainStride: UInt64 = [7, 10, 14].contains(pointerFormat) ? 4 : (pointerFormat == 11 ? 1 : ([1, 9, 12, 13].contains(pointerFormat) ? 8 : 4))
                        var chainOffset = initialOffset, visited = Set<UInt64>()
                        while true {
                            guard chainOffset <= pageSize, pointerWidth <= pageSize - chainOffset,
                                  chainOffset % chainStride == 0,
                                  visited.insert(chainOffset).inserted, evidence.count < maximumFixups else { throw error("chain loop, alignment, page overflow, or fixup limit") }
                            let (pageOffset, pageOverflow) = page.multipliedReportingOverflow(by: pageSize)
                            let (pageRelative, pageAddOverflow) = segmentDelta.addingReportingOverflow(pageOffset)
                            let (segmentRelative, slotAddOverflow) = pageRelative.addingReportingOverflow(chainOffset)
                            guard !pageOverflow, !pageAddOverflow, !slotAddOverflow,
                                  segmentRelative <= segment.vmSize, pointerWidth <= segment.vmSize - segmentRelative else { throw error("fixup slot outside segment VM range or arithmetic overflow") }
                            let (slotVM, vmOverflow) = segment.vm.addingReportingOverflow(segmentRelative)
                            guard !vmOverflow, visitedFixupSlots.insert(slotVM).inserted else { throw error("fixup slot VM address overflow or duplicate chain start") }
                            guard segmentRelative < segment.fileSize, pointerWidth <= segment.fileSize - segmentRelative else { throw error("fixup slot is not file-backed") }
                            let (slotFile, fileOverflow) = segment.file.addingReportingOverflow(segmentRelative)
                            guard !fileOverflow, slotFile <= slice.fileSize, pointerWidth <= slice.fileSize - slotFile else { throw error("fixup slot file offset overflow/out of slice") }
                            let raw = [3, 4, 5].contains(pointerFormat)
                                ? UInt64(try read32(data, base + slotFile, little))
                                : try read64(data, base + slotFile, little)
                            let decoded = decode(raw: raw, format: pointerFormat, imageBase: imageBase,
                                                 imports: imports, segments: segments, maxValidPointer: maxValidPointer,
                                                 sharedCacheBaseVMAddress: slice.sharedCacheBaseVMAddress)
                            evidence.append(.init(slotVMAddress: slotVM, slotFileOffset: slotFile, rawValue: raw, source: decoded.source, pointerFormat: pointerFormat, targetVMAddress: decoded.target, importOrdinal: decoded.importIndex, symbolName: decoded.symbol, libraryOrdinal: decoded.libraryOrdinal, weakImport: decoded.weak, addend: decoded.addend, isAuthenticated: decoded.auth, authenticationKey: decoded.key, diversity: decoded.diversity, addressDiversity: decoded.addrDiv, diagnostics: decoded.diagnostics))
                            guard decoded.next > 0 else { break }
                            let (nextOffset, overflow) = chainOffset.addingReportingOverflow(UInt64(decoded.next) * decoded.stride)
                            guard !overflow, nextOffset > chainOffset, nextOffset < pageSize else { throw error("next pointer leaves page") }
                            chainOffset = nextOffset
                        }
                    }
                }
            }
            let startsRange = (startsOff, startsOff + startsInfoEnd)
            let importStride: UInt64 = importFormat == 1 ? 4 : (importFormat == 2 ? 8 : 16)
            let importBytes = UInt64(importCount) * importStride
            let importRange = (importsOff, importsOff + importBytes)
            let symbolsRange = (symbolsOff, blobSize)
            func overlaps(_ a: (UInt64, UInt64), _ b: (UInt64, UInt64)) -> Bool {
                a.0 < a.1 && b.0 < b.1 && a.0 < b.1 && b.0 < a.1
            }
            guard !overlaps(startsRange, importRange), !overlaps(startsRange, symbolsRange),
                  importCount == 0 || !overlaps(importRange, symbolsRange) else {
                throw error("starts/imports/symbols payload regions overlap")
            }
        }
        let chainedSlots = Set(evidence.map(\.slotVMAddress))
        for bind in classicBinds where bind.vmAddress != nil {
            guard let vm = bind.vmAddress, !chainedSlots.contains(vm) else { continue }
            evidence.append(.init(slotVMAddress: vm, slotFileOffset: bind.fileOffset, rawValue: 0, source: .classicBind, pointerFormat: nil, targetVMAddress: nil, importOrdinal: nil, symbolName: bind.symbol, libraryOrdinal: bind.libraryOrdinal, weakImport: bind.weakImport, addend: bind.addend, isAuthenticated: false, authenticationKey: nil, diversity: nil, addressDiversity: false, diagnostics: ["Classic bind opcode identifies an import at this exact pointer slot; provider address is unresolved."]))
        }
        return .init(schemaVersion: 1, pointers: evidence.sorted { $0.slotVMAddress < $1.slotVMAddress }, diagnostics: reportDiagnostics)
    }

    private struct Decoded { let source: MachOPointerSource; let target: UInt64?; let importIndex: UInt32?; let symbol: String?; let libraryOrdinal: Int64?; let weak: Bool; let addend: Int64?; let auth: Bool; let key: UInt8?; let diversity: UInt16?; let addrDiv: Bool; let next: UInt32; let stride: UInt64; let diagnostics: [String] }

    private func decode(raw: UInt64, format: UInt16, imageBase: UInt64, imports: [Import],
                        segments: [Segment], maxValidPointer: UInt32,
                        sharedCacheBaseVMAddress: UInt64?) -> Decoded {
        func unresolved(_ message: String, next: UInt32 = 0, stride: UInt64 = 4) -> Decoded {
            .init(source: .unresolved, target: nil, importIndex: nil, symbol: nil, libraryOrdinal: nil,
                  weak: false, addend: nil, auth: false, key: nil, diversity: nil, addrDiv: false,
                  next: next, stride: stride, diagnostics: [message])
        }
        func signed(_ value: UInt64, bits: UInt64) -> Int64 {
            let shift = 64 - bits
            return Int64(bitPattern: value << shift) >> shift
        }
        func imported(_ index: UInt32, addend: Int64, next: UInt32, stride: UInt64,
                      auth: Bool = false, key: UInt8? = nil, diversity: UInt16? = nil,
                      addrDiv: Bool = false) -> Decoded {
            guard Int(index) < imports.count else { return unresolved("chained bind ordinal outside imports table", next: next, stride: stride) }
            let item = imports[Int(index)]
            let (combined, overflow) = item.addend.addingReportingOverflow(addend)
            guard !overflow else { return unresolved("chained bind addend overflow", next: next, stride: stride) }
            return .init(source: .chainedBind, target: nil, importIndex: index, symbol: item.name,
                         libraryOrdinal: item.ordinal, weak: item.weak, addend: combined, auth: auth,
                         key: key, diversity: diversity, addrDiv: addrDiv, next: next, stride: stride, diagnostics: [])
        }
        func rebased(_ target: UInt64, next: UInt32, stride: UInt64, authenticated: Bool = false,
                     key: UInt8? = nil, diversity: UInt16? = nil, addrDiv: Bool = false,
                     high8: UInt64? = nil, base: UInt64? = nil) -> Decoded {
            let (value, overflow) = (base ?? 0).addingReportingOverflow(target)
            guard !overflow else { return unresolved("chained rebase target overflow", next: next, stride: stride) }
            let composed: UInt64
            if let high8 { composed = (value & 0x00FFFFFFFFFFFFFF) | ((high8 & 0xFF) << 56) }
            else { composed = value }
            return .init(source: .chainedRebase, target: composed, importIndex: nil, symbol: nil,
                         libraryOrdinal: nil, weak: false, addend: nil, auth: authenticated, key: key,
                         diversity: diversity, addrDiv: addrDiv, next: next, stride: stride, diagnostics: [])
        }
        switch format {
        case 2, 6: // DYLD_CHAINED_PTR_64 / _64_OFFSET
            let bind = (raw >> 63) != 0, next = UInt32((raw >> 51) & 0xFFF)
            if bind {
                guard (raw & (0x7FFFF << 32)) == 0 else { return unresolved("64-bit chained bind reserved bits are nonzero", next: next, stride: 4) }
                let index = UInt32(raw & 0xFFFFFF), inline = Int64((raw >> 24) & 0xFF)
                return imported(index, addend: inline, next: next, stride: 4)
            }
            guard (raw & (0x7F << 44)) == 0 else { return unresolved("64-bit chained rebase reserved bits are nonzero", next: next, stride: 4) }
            let target = raw & 0xFFFFFFFFF, high8 = (raw >> 36) & 0xFF
            return format == 6
                ? rebased(target, next: next, stride: 4, high8: high8, base: imageBase)
                : rebased(target, next: next, stride: 4, high8: high8)

        case 3: // DYLD_CHAINED_PTR_32
            let bind = (raw >> 31) != 0, next = UInt32((raw >> 26) & 0x1F)
            if bind { return imported(UInt32(raw & 0xFFFFF), addend: Int64((raw >> 20) & 0x3F), next: next, stride: 4) }
            let encodedTarget = raw & 0x03FFFFFF
            guard encodedTarget <= UInt64(maxValidPointer) else {
                return unresolved("32-bit chain entry is a non-pointer value above max_valid_pointer", next: next, stride: 4)
            }
            let (target, overflow) = imageBase.addingReportingOverflow(encodedTarget)
            return overflow ? unresolved("32-bit chained rebase overflow", next: next, stride: 4)
                : rebased(target, next: next, stride: 4)

        case 1, 7, 9, 10, 12: // ARM64E family; bit positions follow Apple's fixup-chains.h
            let bind = ((raw >> 62) & 1) != 0, auth = ((raw >> 63) & 1) != 0
            let next = UInt32((raw >> 51) & 0x7FF)
            let stride: UInt64 = (format == 7 || format == 10) ? 4 : 8
            if bind {
                let ordinalBits: UInt64 = format == 12 ? 24 : 16
                let ordinal = UInt32(raw & ((1 << ordinalBits) - 1))
                let zeroBits: UInt64 = format == 12 ? ((raw >> 24) & 0xFF) : ((raw >> 16) & 0xFFFF)
                guard zeroBits == 0 else { return unresolved("ARM64E chained bind reserved/zero field is nonzero", next: next, stride: stride) }
                if auth {
                    let diversity = UInt16((raw >> 32) & 0xFFFF)
                    let addrDiv = ((raw >> 48) & 1) != 0
                    let key = UInt8((raw >> 49) & 0x3)
                    return imported(ordinal, addend: 0, next: next, stride: stride,
                                    auth: true, key: key, diversity: diversity, addrDiv: addrDiv)
                }
                let addendBits = (raw >> (format == 12 ? 32 : 32)) & 0x7FFFF
                return imported(ordinal, addend: signed(addendBits, bits: 19), next: next, stride: stride)
            }
            if auth {
                let target = raw & 0xFFFFFFFF
                let diversity = UInt16((raw >> 32) & 0xFFFF)
                let addrDiv = ((raw >> 48) & 1) != 0
                let key = UInt8((raw >> 49) & 0x3)
                return rebased(target, next: next, stride: stride, authenticated: true,
                               key: key, diversity: diversity, addrDiv: addrDiv, base: imageBase)
            }
            let target = raw & ((1 << 43) - 1), high8 = (raw >> 43) & 0xFF
            let usesOffset = format == 7 || format == 9 || format == 12
            return usesOffset ? rebased(target, next: next, stride: stride, high8: high8, base: imageBase)
                              : rebased(target, next: next, stride: stride, high8: high8)

        case 13: // ARM64E shared-cache pointer: target is cache-relative.
            let auth = ((raw >> 63) & 1) != 0, next = UInt32((raw >> 52) & 0x7FF)
            let target = raw & ((1 << 34) - 1)
            if auth {
                let diversity = UInt16((raw >> 34) & 0xFFFF), addrDiv = ((raw >> 50) & 1) != 0
                let key: UInt8 = ((raw >> 51) & 1) != 0 ? 2 : 0
                guard let cacheBase = sharedCacheBaseVMAddress else {
                    return .init(source: .unresolved, target: nil, importIndex: nil, symbol: nil, libraryOrdinal: nil,
                                 weak: false, addend: nil, auth: true, key: key, diversity: diversity, addrDiv: addrDiv,
                                 next: next, stride: 8, diagnostics: ["shared-cache authenticated target is cache-relative; exact shared-cache base is unavailable."])
                }
                return rebased(target, next: next, stride: 8, authenticated: true, key: key,
                               diversity: diversity, addrDiv: addrDiv, base: cacheBase)
            }
            guard (raw & (0x3FF << 42)) == 0 else { return unresolved("ARM64E shared-cache unused bits are nonzero", next: next, stride: 8) }
            let high8 = (raw >> 34) & 0xFF
            guard let cacheBase = sharedCacheBaseVMAddress else {
                return .init(source: .unresolved, target: nil, importIndex: nil, symbol: nil, libraryOrdinal: nil,
                             weak: false, addend: nil, auth: false, key: nil, diversity: nil, addrDiv: false,
                             next: next, stride: 8, diagnostics: ["shared-cache rebase is cache-relative; exact shared-cache base is unavailable (raw target=\(target), high8=\(high8))."])
            }
            return rebased(target, next: next, stride: 8, high8: high8, base: cacheBase)

        case 4: // DYLD_CHAINED_PTR_32_CACHE
            let next = UInt32((raw >> 30) & 0x3), target = raw & 0x3FFFFFFF
            guard let cacheBase = sharedCacheBaseVMAddress else {
                return .init(source: .unresolved, target: nil, importIndex: nil, symbol: nil, libraryOrdinal: nil,
                             weak: false, addend: nil, auth: false, key: nil, diversity: nil, addrDiv: false,
                             next: next, stride: 4, diagnostics: ["32-bit shared-cache target is cache-relative; exact cache base unavailable."])
            }
            return rebased(target, next: next, stride: 4, base: cacheBase)
        case 5: // DYLD_CHAINED_PTR_32_FIRMWARE
            let next = UInt32((raw >> 26) & 0x3F), target = raw & 0x03FFFFFF
            return rebased(target, next: next, stride: 4)
        case 8, 11: // kernel cache formats
            let next = UInt32((raw >> 51) & 0xFFF), auth = ((raw >> 63) & 1) != 0
            let target = raw & ((1 << 30) - 1), cacheLevel = UInt8((raw >> 30) & 0x3)
            let diversity = UInt16((raw >> 32) & 0xFFFF), addrDiv = ((raw >> 48) & 1) != 0
            let key = UInt8((raw >> 49) & 0x3)
            return .init(source: .unresolved, target: nil, importIndex: nil, symbol: nil, libraryOrdinal: nil,
                         weak: false, addend: nil, auth: auth, key: auth ? key : nil,
                         diversity: auth ? diversity : nil, addrDiv: auth && addrDiv, next: next,
                         stride: format == 11 ? 1 : 4,
                         diagnostics: ["kernel-cache pointer retained as raw evidence; cache level \(cacheLevel), target \(target); cache base is unavailable."])
        case 14: // ARM64E segmented format, target is a segment index plus segment offset.
            let next = UInt32((raw >> 51) & 0xFFF), auth = ((raw >> 63) & 1) != 0
            let segmentIndex = Int((raw >> 28) & 0xF), targetOffset = raw & 0x0FFFFFFF
            if !auth && (raw & (0x7FFFF << 32)) != 0 {
                return unresolved("ARM64E segmented rebase padding bits are nonzero", next: next, stride: 4)
            }
            guard segmentIndex < segments.count else { return unresolved("segmented pointer target segment index is out of range", next: next, stride: 4) }
            let targetSegment = segments[segmentIndex]
            guard targetOffset < targetSegment.vmSize else { return unresolved("segmented pointer target offset is outside target segment", next: next, stride: 4) }
            let (targetVM, overflow) = targetSegment.vm.addingReportingOverflow(targetOffset)
            guard !overflow else { return unresolved("segmented pointer target VM address overflow", next: next, stride: 4) }
            if auth {
                let diversity = UInt16((raw >> 32) & 0xFFFF), addrDiv = ((raw >> 48) & 1) != 0
                let key = UInt8((raw >> 49) & 0x3)
                return rebased(targetVM, next: next, stride: 4, authenticated: true, key: key,
                               diversity: diversity, addrDiv: addrDiv)
            }
            return rebased(targetVM, next: next, stride: 4)
        default:
            return unresolved("unsupported chained pointer format \(format)")
        }
    }
    private func parseImports(_ d: Data, payload: UInt64, payloadSize: UInt64, offset: UInt64, count: UInt32, format: UInt32, symbolsOffset: UInt64, symbolsFormat: UInt32, little: Bool) throws -> [Import] {
        let stride: UInt64 = format == 1 ? 4 : format == 2 ? 8 : format == 3 ? 16 : 0
        guard stride > 0, offset <= payloadSize, UInt64(count) <= (payloadSize - offset) / stride else { throw error("chained imports table bounds/format") }
        return try (0..<count).map { index in
            let p = payload + offset + UInt64(index) * stride
            let word = try read32(d,p,little)
            let ordinal: Int64, weak: Bool, nameOffset: UInt64, addend: Int64
            if format == 3 {
                let ordinalBits = try read16(d, p, little), flags = try read16(d, p + 2, little)
                guard (flags & 0xFFFE) == 0 else { throw error("DYLD_CHAINED_IMPORT_ADDEND64 reserved bits") }
                ordinal = Int64(Int16(bitPattern: ordinalBits)); weak = (flags & 1) != 0
                nameOffset = UInt64(try read32(d, p + 4, little)); addend = Int64(bitPattern: try read64(d, p + 8, little))
            } else {
                ordinal = Int64(Int8(bitPattern: UInt8(word & 0xFF))); weak = (word & 0x100) != 0
                nameOffset = UInt64(word >> 9); addend = format == 2 ? Int64(Int32(bitPattern: try read32(d,p+4,little))) : 0
            }
            var name: String?
            if symbolsFormat == 0 {
                guard symbolsOffset <= payloadSize, nameOffset < payloadSize - symbolsOffset else { throw error("chained import symbol-name offset") }
                name = try cString(d, payload + symbolsOffset + nameOffset, Int(payloadSize - symbolsOffset - nameOffset))
            }
            return Import(ordinal:ordinal,weak:weak,name:name,addend:addend)
        }
    }
    private func error(_ value: String) -> MachOLinkEditParseError { .invalid("chained pointer resolution: \(value)") }
    private func bytes(_ d:Data,_ o:UInt64,_ n:UInt64)throws->[UInt8] { guard o <= UInt64(d.count), n <= UInt64(d.count)-o else { throw error("truncated data") }; return Array(d[Int(o)..<Int(o+n)]) }
    private func read16(_ d:Data,_ o:UInt64,_ l:Bool)throws->UInt16 { let b=try bytes(d,o,2); let v=UInt16(b[0]) | UInt16(b[1])<<8; return l ? v : v.byteSwapped }
    private func read32(_ d:Data,_ o:UInt64,_ l:Bool)throws->UInt32 { let b=try bytes(d,o,4); let v=UInt32(b[0]) | UInt32(b[1])<<8 | UInt32(b[2])<<16 | UInt32(b[3])<<24; return l ? v : v.byteSwapped }
    private func read64(_ d:Data,_ o:UInt64,_ l:Bool)throws->UInt64 { let b=try bytes(d,o,8); var v:UInt64=0; for i in 0..<8 { v |= UInt64(b[i]) << (i*8) }; return l ? v : v.byteSwapped }
    private func fixedString(_ d:Data,_ o:UInt64,_ n:Int)throws->String { String(decoding:try bytes(d,o,UInt64(n)).prefix { $0 != 0 },as:UTF8.self) }
    private func cString(_ d:Data,_ o:UInt64,_ n:Int)throws->String { let b=try bytes(d,o,UInt64(n)); guard let end=b.firstIndex(of:0) else { throw error("unterminated symbol") }; return String(decoding:b[..<end],as:UTF8.self) }
}

public struct MachOResolvedPointer: Codable, Equatable, Sendable {
    public let slotVMAddress: UInt64
    public let targetVMAddress: UInt64?
    public let symbolName: String?
    public let source: MachOPointerSource
    public let isAuthenticated: Bool
    public let diagnostics: [String]
}

/// Exact-slot resolver. A bind is never converted into a local VM address.
public struct MachOObjectiveCPointerResolver: Sendable {
    private let bySlot: [UInt64: MachOPointerSlotEvidence]
    public init(evidence: [MachOPointerSlotEvidence]) { self.bySlot = Dictionary(evidence.map { ($0.slotVMAddress, $0) }, uniquingKeysWith: { first, _ in first }) }
    public func resolve(rawValue: UInt64, slotVMAddress: UInt64, absoluteTargetIsFileBacked: Bool) -> MachOResolvedPointer {
        if let fixup = bySlot[slotVMAddress] {
            return .init(slotVMAddress: slotVMAddress, targetVMAddress: fixup.source == .chainedRebase ? fixup.targetVMAddress : nil, symbolName: fixup.symbolName, source: fixup.source, isAuthenticated: fixup.isAuthenticated, diagnostics: fixup.diagnostics)
        }
        return .init(slotVMAddress: slotVMAddress, targetVMAddress: rawValue == 0 || !absoluteTargetIsFileBacked ? nil : rawValue, symbolName: nil, source: rawValue == 0 ? .absolute : (absoluteTargetIsFileBacked ? .absolute : .unresolved), isAuthenticated: false, diagnostics: absoluteTargetIsFileBacked || rawValue == 0 ? [] : ["No exact-slot fixup evidence and raw pointer is not a validated local file-backed VM address."])
    }
}
