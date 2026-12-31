import Foundation

public enum DyldSharedCacheAdvancedAnalyzer {
    public static func decodeSubcacheEntries(_ data: Data,
        profile: CoreDyldSubcacheLayoutProfile = .observed21A350) throws -> [CoreDyldSubcacheEntryEvidence] {
        guard data.count >= profile.minimumHeaderSize else { throw CoreDyldAdvancedDecodeError.truncated }
        let offset = UInt64(try u32(data, profile.subcacheArrayOffsetField))
        let count = UInt64(try u32(data, profile.subcacheArrayCountField))
        let (bytes, mulOverflow) = count.multipliedReportingOverflow(by: 56)
        let (end, addOverflow) = offset.addingReportingOverflow(bytes)
        guard !mulOverflow, !addOverflow, end <= UInt64(data.count), count <= 4096 else { throw CoreDyldAdvancedDecodeError.invalidRange }
        var result: [CoreDyldSubcacheEntryEvidence] = []; var seen = Set<UUID>()
        for index in 0..<Int(count) {
            let base = Int(offset) + index * 56
            let uuid = uuidAt(data, base)
            guard uuid != zeroUUID, seen.insert(uuid).inserted else { throw CoreDyldAdvancedDecodeError.duplicateUUID }
            let suffixBytes = data[(base + 24)..<(base + 56)].prefix { $0 != 0 }
            guard let suffix = String(data: suffixBytes, encoding: .ascii), !suffix.isEmpty,
                  suffix.allSatisfy({ $0.isLetter || $0.isNumber || "._-".contains($0) }) else {
                throw CoreDyldAdvancedDecodeError.invalidSuffix
            }
            result.append(.init(uuid: uuid, cacheVMOffset: try u64(data, base + 16), fileSuffix: suffix))
        }
        return result
    }

    /// Parses slide-info metadata only. No pointer is rewritten and no PAC signature is generated.
    public static func decodeSlideInfo(_ data: Data, fileOffset: UInt64, fileSize: UInt64) throws -> CoreDyldSlideInfoEvidence {
        let (end, overflow) = fileOffset.addingReportingOverflow(fileSize)
        guard !overflow, end <= UInt64(data.count), fileSize >= 4 else { throw CoreDyldAdvancedDecodeError.invalidRange }
        let base = Int(fileOffset), limit = Int(end), version = try u32(data, base)
        func array(_ offset: UInt32, _ count: UInt32, _ stride: UInt64) throws -> [UInt16] {
            let (bytes, m) = UInt64(count).multipliedReportingOverflow(by: stride)
            let (start, a) = UInt64(base).addingReportingOverflow(UInt64(offset))
            let (finish, b) = start.addingReportingOverflow(bytes)
            guard !m, !a, !b, finish <= UInt64(limit), count <= 1_000_000 else { throw CoreDyldAdvancedDecodeError.invalidRange }
            var values: [UInt16] = []
            values.reserveCapacity(Int(count))
            for index in 0..<Int(count) {
                values.append(try u16(data, Int(start) + index * Int(stride)))
            }
            return values
        }
        switch version {
        case 1:
            guard fileSize >= 24 else { throw CoreDyldAdvancedDecodeError.truncated }
            let toc = try array(try u32(data, base + 4), try u32(data, base + 8), 2)
            let entrySize = try u32(data, base + 20)
            guard entrySize == 128 else { throw CoreDyldAdvancedDecodeError.invalidRange }
            let (bytes, m) = UInt64(try u32(data, base + 16)).multipliedReportingOverflow(by: UInt64(entrySize))
            let (start, a) = UInt64(base).addingReportingOverflow(UInt64(try u32(data, base + 12)))
            let (finish, b) = start.addingReportingOverflow(bytes)
            guard !m, !a, !b, finish <= UInt64(limit) else { throw CoreDyldAdvancedDecodeError.invalidRange }
            return .init(version: version, pageSize: 4096, pageStarts: toc, pageExtras: [], deltaMask: nil, valueAdd: nil, authenticationValueAdd: nil)
        case 2, 4:
            guard fileSize >= 40 else { throw CoreDyldAdvancedDecodeError.truncated }
            let page = try u32(data, base + 4), starts = try array(try u32(data, base + 8), try u32(data, base + 12), 2)
            let extras = try array(try u32(data, base + 16), try u32(data, base + 20), 2)
            let mask = try u64(data, base + 24), add = try u64(data, base + 32)
            guard page == 4096 || page == 16384 else { throw CoreDyldAdvancedDecodeError.invalidPageSize }
            guard mask != 0 else { throw CoreDyldAdvancedDecodeError.invalidRange }
            guard starts.allSatisfy({ start in
                if start == 0xFFFF { return true }
                return (start & 0xC000) == 0x8000 ? Int(start & 0x3FFF) < extras.count : Int(start & 0x3FFF) < Int(page)
            }) else { throw CoreDyldAdvancedDecodeError.invalidPageStart }
            return .init(version: version, pageSize: page, pageStarts: starts, pageExtras: extras, deltaMask: mask, valueAdd: add, authenticationValueAdd: nil)
        case 3:
            guard fileSize >= 20 else { throw CoreDyldAdvancedDecodeError.truncated }
            let page = try u32(data, base + 4), count = try u32(data, base + 8), auth = try u64(data, base + 12)
            guard page == 4096 || page == 16384 else { throw CoreDyldAdvancedDecodeError.invalidPageSize }
            return .init(version: version, pageSize: page, pageStarts: try array(20, count, 2), pageExtras: [], deltaMask: nil, valueAdd: nil, authenticationValueAdd: auth)
        case 5:
            guard fileSize >= 20 else { throw CoreDyldAdvancedDecodeError.truncated }
            let page = try u32(data, base + 4), count = try u32(data, base + 8), add = try u64(data, base + 12)
            guard page == 4096 || page == 16384 else { throw CoreDyldAdvancedDecodeError.invalidPageSize }
            return .init(version: version, pageSize: page, pageStarts: try array(20, count, 2), pageExtras: [], deltaMask: nil, valueAdd: add, authenticationValueAdd: nil)
        default: throw CoreDyldAdvancedDecodeError.unsupportedSlideVersion(version)
        }
    }

    /// Build38-derived v3/v5 arm64e chain decoder. Results are evidence only; it never mutates cache bytes.
    public static func resolveArm64ePage(_ info: CoreDyldSlideInfoEvidence, pageIndex: Int,
        pageVMAddress: UInt64, pageBytes: Data, maximumHops: Int? = nil) throws -> [CoreDyldSlidePointerEvidence] {
        guard info.version == 3 || info.version == 5 else { throw CoreDyldAdvancedDecodeError.unsupportedSlideVersion(info.version) }
        guard info.pageStarts.indices.contains(pageIndex) else { throw CoreDyldAdvancedDecodeError.invalidPageStart }
        let pageSize = Int(info.pageSize)
        guard pageBytes.count >= pageSize else { throw CoreDyldAdvancedDecodeError.chainOutOfPage }
        let first = info.pageStarts[pageIndex]
        if first == 0xFFFF { return [] }
        guard Int(first) <= pageSize - 8, Int(first) % 8 == 0 else { throw CoreDyldAdvancedDecodeError.invalidPageStart }
        let limit = min(maximumHops ?? pageSize / 8, pageSize / 8)
        var offset = Int(first), visited = Set<Int>(), output: [CoreDyldSlidePointerEvidence] = []
        for _ in 0..<limit {
            guard offset >= 0, offset <= pageSize - 8, offset % 8 == 0 else { throw CoreDyldAdvancedDecodeError.chainOutOfPage }
            guard visited.insert(offset).inserted else { throw CoreDyldAdvancedDecodeError.chainCycle }
            let raw = read64(pageBytes, offset)
            let (slot, slotOverflow) = pageVMAddress.addingReportingOverflow(UInt64(offset))
            guard !slotOverflow else { throw CoreDyldAdvancedDecodeError.addressOverflow }
            let auth = raw >> 63 != 0
            let next = info.version == 3 ? UInt16((raw >> 51) & 0x7FF) : UInt16((raw >> 52) & 0x7FF)
            let target: UInt64
            let key: UInt8?, diversity: UInt16?, addressDiversity: Bool?
            if info.version == 3 {
                if auth {
                    let (sum, overflow) = (info.authenticationValueAdd ?? 0).addingReportingOverflow(raw & 0xFFFF_FFFF)
                    guard !overflow else { throw CoreDyldAdvancedDecodeError.invalidRange }
                    target = sum; key = UInt8((raw >> 49) & 0x3); diversity = UInt16((raw >> 32) & 0xFFFF); addressDiversity = ((raw >> 48) & 1) != 0
                } else {
                    let payload = raw & ((UInt64(1) << 51) - 1)
                    target = ((payload & 0x0007_F800_0000_0000) << 13) | (payload & 0x0000_07FF_FFFF_FFFF)
                    key = nil; diversity = nil; addressDiversity = nil
                }
            } else {
                let (sum, overflow) = (info.valueAdd ?? 0).addingReportingOverflow(raw & 0x3_FFFF_FFFF)
                guard !overflow else { throw CoreDyldAdvancedDecodeError.invalidRange }
                target = sum
                key = auth ? UInt8((raw >> 51) & 1) : nil
                diversity = auth ? UInt16((raw >> 34) & 0xFFFF) : nil
                addressDiversity = auth ? ((raw >> 50) & 1) != 0 : nil
            }
            output.append(.init(slotVMAddress: slot, rawValue: raw, targetVMAddress: target,
                isAuthenticated: auth, authenticationKey: key, diversity: diversity,
                usesAddressDiversity: addressDiversity, nextPointerStride: next,
                authenticationSignatureVerified: false))
            if next == 0 { return output }
            let (delta, mul) = UInt64(next).multipliedReportingOverflow(by: 8)
            let (newOffset, add) = UInt64(offset).addingReportingOverflow(delta)
            guard !mul, !add, newOffset > UInt64(offset), newOffset <= UInt64(pageSize - 8) else { throw CoreDyldAdvancedDecodeError.chainOutOfPage }
            offset = Int(newOffset)
        }
        throw CoreDyldAdvancedDecodeError.chainLimitExceeded
    }

    public static func auditMemberSet(main: CoreDyldCacheMemberEvidence, entries: [CoreDyldSubcacheEntryEvidence],
        members: [CoreDyldCacheMemberEvidence], symbolFileUUID: UUID? = nil) -> CoreDyldSubcacheSetAuditEvidence {
        let grouped = Dictionary(grouping: members, by: \.uuid)
        let duplicates = grouped.filter { $0.value.count > 1 }.keys.sorted { $0.uuidString < $1.uuidString }
        let subcaches = members.filter { $0.kind == .subcache }
        let missing = entries.filter { entry in !subcaches.contains { $0.uuid == entry.uuid && $0.fileName.hasSuffix(entry.fileSuffix) } }.map(\.fileSuffix).sorted()
        let expected = Set(entries.map(\.uuid))
        let unexpected = subcaches.filter { !expected.contains($0.uuid) }.map(\.fileName).sorted()
        let symbolMatched = symbolFileUUID == nil || members.contains { $0.uuid == symbolFileUUID && $0.kind == .symbols }
        let all = members.flatMap { member in member.mappings.map { (member.fileName, $0) } }.sorted { $0.1.address < $1.1.address }
        var overlaps: [String] = []
        if all.count > 1 {
            for index in 1..<all.count {
                let previous = all[index - 1], current = all[index]
                let (previousEnd, overflow) = previous.1.address.addingReportingOverflow(previous.1.size)
                if !overflow && current.1.address < previousEnd {
                    overlaps.append("\(previous.0) ↔ \(current.0) @0x\(String(current.1.address, radix: 16))")
                }
            }
        }
        let mainMatched = members.contains { $0.uuid == main.uuid && $0.fileName == main.fileName && $0.kind == .main }
        return .init(mainCacheUUID: main.uuid, expectedSubcacheCount: entries.count,
            matchedSubcacheCount: entries.count - missing.count, missingSuffixes: missing, unexpectedMembers: unexpected,
            duplicateUUIDs: duplicates, symbolFileMatched: symbolMatched && mainMatched,
            mappingCount: all.count, overlappingMappingRanges: overlaps)
    }

    private static let zeroUUID = UUID(uuid: (0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0))
    private static func uuidAt(_ d: Data, _ o: Int) -> UUID { let b = Array(d[o..<(o+16)]); return UUID(uuid:(b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15])) }
    private static func u16(_ d: Data, _ o: Int) throws -> UInt16 { guard o >= 0, o+2 <= d.count else { throw CoreDyldAdvancedDecodeError.invalidRange }; return UInt16(d[o]) | UInt16(d[o+1]) << 8 }
    private static func u32(_ d: Data, _ o: Int) throws -> UInt32 { guard o >= 0, o+4 <= d.count else { throw CoreDyldAdvancedDecodeError.invalidRange }; return (0..<4).reduce(UInt32(0)) { $0 | UInt32(d[o+$1]) << (8*$1) } }
    private static func u64(_ d: Data, _ o: Int) throws -> UInt64 { guard o >= 0, o+8 <= d.count else { throw CoreDyldAdvancedDecodeError.invalidRange }; return (0..<8).reduce(UInt64(0)) { $0 | UInt64(d[o+$1]) << (8*$1) } }
    private static func read64(_ d: Data, _ o: Int) -> UInt64 { (0..<8).reduce(UInt64(0)) { $0 | UInt64(d[o+$1]) << (8*$1) } }
}

public enum DyldSharedCacheOwnershipAnalyzer {
    /// Decodes a member's UUID and mapping table. It validates both VM and file ranges.
    public static func decodeMember(_ data: Data, expectedUUID: UUID, fileName: String,
                                    kind: CoreDyldCacheMemberEvidence.Kind) throws -> CoreDyldCacheMemberEvidence {
        guard data.count >= 104 else { throw CoreDyldAdvancedDecodeError.truncated }
        guard DyldSharedCacheAdvancedAnalyzer.uuidAtForOwnership(data, 88) == expectedUUID else { throw CoreDyldAdvancedDecodeError.invalidRange }
        let offset = UInt64(try DyldSharedCacheAdvancedAnalyzer.u32ForOwnership(data, 16))
        let count = UInt64(try DyldSharedCacheAdvancedAnalyzer.u32ForOwnership(data, 20))
        let (bytes, mul) = count.multipliedReportingOverflow(by: 32)
        let (end, add) = offset.addingReportingOverflow(bytes)
        guard !mul, !add, end <= UInt64(data.count), count <= 4096 else { throw CoreDyldAdvancedDecodeError.invalidRange }
        var mappings: [DyldSharedCacheMappingEvidence] = []
        for index in 0..<Int(count) {
            let base = Int(offset) + index * 32
            let address = try DyldSharedCacheAdvancedAnalyzer.u64ForOwnership(data, base)
            let size = try DyldSharedCacheAdvancedAnalyzer.u64ForOwnership(data, base + 8)
            let fileOffset = try DyldSharedCacheAdvancedAnalyzer.u64ForOwnership(data, base + 16)
            let (vmEnd, vmOverflow) = address.addingReportingOverflow(size)
            let (fileEnd, fileOverflow) = fileOffset.addingReportingOverflow(size)
            guard size > 0, !vmOverflow, !fileOverflow, fileEnd <= UInt64(data.count), vmEnd > address else { throw CoreDyldAdvancedDecodeError.invalidRange }
            mappings.append(.init(address: address, size: size, fileOffset: fileOffset,
                maxProtection: try DyldSharedCacheAdvancedAnalyzer.u32ForOwnership(data, base + 24),
                initialProtection: try DyldSharedCacheAdvancedAnalyzer.u32ForOwnership(data, base + 28)))
        }
        return .init(uuid: expectedUUID, fileName: fileName, kind: kind, fileSize: UInt64(data.count), mappings: mappings)
    }

    /// Resolves only unique mappings. Overlaps deliberately produce nil, never a guessed owner.
    public static func owner(of vmAddress: UInt64, members: [CoreDyldCacheMemberEvidence]) -> CoreDyldCacheAddressOwner? {
        let matches = members.flatMap { member in member.mappings.compactMap { mapping -> CoreDyldCacheAddressOwner? in
            let (end, overflow) = mapping.address.addingReportingOverflow(mapping.size)
            guard !overflow, vmAddress >= mapping.address, vmAddress < end else { return nil }
            let (fileOffset, fileOverflow) = mapping.fileOffset.addingReportingOverflow(vmAddress - mapping.address)
            guard !fileOverflow, fileOffset < member.fileSize else { return nil }
            return .init(memberUUID: member.uuid, memberFileName: member.fileName, fileOffset: fileOffset)
        }}
        return matches.count == 1 ? matches[0] : nil
    }

    /// Verifies the decoded raw slot word against the actual member bytes before reporting ownership.
    public static func verifyPointer(slotVMAddress: UInt64, rawValue: UInt64, targetVMAddress: UInt64?,
        expectedSourceMemberUUID: UUID, members: [CoreDyldCacheMemberEvidence], memberData: [UUID: Data], expectedMemberSHA256: [UUID: String]) -> CoreDyldPointerOwnershipEvidence {
        let source = owner(of: slotVMAddress, members: members)
        guard let source, let targetVMAddress else {
            let ambiguous = ownerMatchCount(slotVMAddress, members) > 1
            return .init(slotVMAddress: slotVMAddress, targetVMAddress: targetVMAddress,
                status: ambiguous ? .ambiguous : .unresolved, sourceOwner: source, targetOwner: nil,
                diagnostics: ["Pointer slot or target has no unique verified cache-member mapping."])
        }
        guard source.memberUUID == expectedSourceMemberUUID,
              let bytes = memberData[source.memberUUID],
              let expectedDigest = expectedMemberSHA256[source.memberUUID],
              SHA256Hasher.hash(bytes).caseInsensitiveCompare(expectedDigest) == .orderedSame,
              source.fileOffset <= UInt64(bytes.count),
              UInt64(8) <= UInt64(bytes.count) - source.fileOffset,
              read64(bytes, Int(source.fileOffset)) == rawValue else {
            return .init(slotVMAddress: slotVMAddress, targetVMAddress: targetVMAddress,
                status: .integrityRejected, sourceOwner: source, targetOwner: owner(of: targetVMAddress, members: members),
                diagnostics: ["Raw pointer slot or source member identity did not match verified member bytes."])
        }
        let target = owner(of: targetVMAddress, members: members)
        guard let target else {
            let ambiguous = ownerMatchCount(targetVMAddress, members) > 1
            return .init(slotVMAddress: slotVMAddress, targetVMAddress: targetVMAddress,
                status: ambiguous ? .ambiguous : .unresolved, sourceOwner: source, targetOwner: nil,
                diagnostics: ["Pointer target has no unique cache-member mapping."])
        }
        return .init(slotVMAddress: slotVMAddress, targetVMAddress: targetVMAddress,
            status: .resolved, sourceOwner: source, targetOwner: target, diagnostics: [])
    }

    private static func ownerMatchCount(_ address: UInt64, _ members: [CoreDyldCacheMemberEvidence]) -> Int {
        members.reduce(0) { count, member in count + member.mappings.filter { mapping in
            let (end, overflow) = mapping.address.addingReportingOverflow(mapping.size)
            return !overflow && address >= mapping.address && address < end
        }.count }
    }
    private static func read64(_ d: Data, _ o: Int) -> UInt64 { (0..<8).reduce(UInt64(0)) { $0 | UInt64(d[o+$1]) << (8*$1) } }
}

private extension DyldSharedCacheAdvancedAnalyzer {
    static func uuidAtForOwnership(_ d: Data, _ o: Int) -> UUID { uuidAt(d, o) }
    static func u32ForOwnership(_ d: Data, _ o: Int) throws -> UInt32 { try u32(d, o) }
    static func u64ForOwnership(_ d: Data, _ o: Int) throws -> UInt64 { try u64(d, o) }
}
