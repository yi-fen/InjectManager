import Foundation

/// Bounded parser for the public dyld shared-cache header and mapping table.
/// Multi-file subcache resolution, slide info, image extraction and optimization tables are separate capabilities.
public struct DyldSharedCacheHeaderAnalyzer: Sendable {
    public init() {}

    public func analyze(_ request: DyldSharedCacheAnalysisRequest) throws -> DyldSharedCacheEvidenceReport {
        let data = request.data
        guard data.count >= 0x68 else { throw BinaryIntelligenceError.malformedInput("dyld shared cache header is truncated") }
        let magicData = data.prefix(16)
        guard let magic = String(data: magicData.prefix(8), encoding: .ascii), magic.hasPrefix("dyld_v1") else {
            throw BinaryIntelligenceError.unsupportedFormat
        }
        let mappingOffset = try u32(data, at: 0x10)
        let mappingCount = try u32(data, at: 0x14)
        let imageCount = try? u32(data, at: 0x1c)
        guard mappingCount > 0, mappingCount <= 4096 else {
            throw BinaryIntelligenceError.malformedInput("dyld shared cache mapping count is outside the supported bound")
        }
        let tableBytes = UInt64(mappingCount) * 32
        let tableStart = UInt64(mappingOffset)
        guard tableStart <= UInt64(data.count), tableBytes <= UInt64(data.count) - tableStart else {
            throw BinaryIntelligenceError.malformedInput("dyld shared cache mapping table exceeds the supplied file")
        }
        var mappings: [DyldSharedCacheMappingEvidence] = []
        for index in 0..<Int(mappingCount) {
            let offset = Int(mappingOffset) + index * 32
            let address = try u64(data, at: offset)
            let size = try u64(data, at: offset + 8)
            let fileOffset = try u64(data, at: offset + 16)
            let maxProtection = try u32(data, at: offset + 24)
            let initialProtection = try u32(data, at: offset + 28)
            guard size > 0 else { throw BinaryIntelligenceError.malformedInput("dyld shared cache contains an empty mapping") }
            // Mapping file offsets can refer to subcache files; retain them as evidence rather than
            // incorrectly rejecting offsets outside the primary cache file.
            mappings.append(.init(address: address, size: size, fileOffset: fileOffset,
                                  maxProtection: maxProtection, initialProtection: initialProtection))
        }
        let uuidBytes = data.subdata(in: 0x58..<0x68)
        let uuid = uuidBytes.allSatisfy({ $0 == 0 }) ? nil :
            uuidBytes.map { String(format: "%02X", $0) }.enumerated().map { index, value in
                ([4, 6, 8, 10].contains(index) ? "-" : "") + value
            }.joined()
        return .init(schemaVersion: 1, inputID: request.inputID, byteCount: UInt64(data.count),
                     magic: String(data: magicData, encoding: .ascii)?.trimmingCharacters(in: .controlCharacters) ?? magic,
                     uuid: uuid, mappingCount: mappingCount, imageCount: imageCount,
                     mappings: mappings, diagnostics: [
                        "已解析公开 dyld_cache_header 的 Magic、UUID、MappingOffset/Count 和主文件映射表。",
                        "Subcache 文件关联、slide info、images、Objective-C 优化表及 pointer ownership 尚未由本解析器解码。"
                     ], analyzerVersion: "injectmanager-dyld-cache-header/0.1.0", confidence: .observed)
    }

    private func u32(_ data: Data, at offset: Int) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else { throw BinaryIntelligenceError.malformedInput("dyld cache integer is out of bounds") }
        return data[offset..<(offset + 4)].enumerated().reduce(UInt32(0)) { $0 | (UInt32($1.element) << (UInt32($1.offset) * 8)) }
    }
    private func u64(_ data: Data, at offset: Int) throws -> UInt64 {
        guard offset >= 0, offset + 8 <= data.count else { throw BinaryIntelligenceError.malformedInput("dyld cache integer is out of bounds") }
        return data[offset..<(offset + 8)].enumerated().reduce(UInt64(0)) { $0 | (UInt64($1.element) << (UInt64($1.offset) * 8)) }
    }
}
