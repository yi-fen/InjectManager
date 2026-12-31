import Foundation

import InjectManagerArchiveBridgeC

public struct ComponentStagingLimits: Sendable, Equatable {
    public let maximumSourceBytes: UInt64
    public let maximumExpandedBytes: UInt64
    public let maximumSingleFileBytes: UInt64
    public let maximumEntries: Int
    public let maximumCompressionRatio: UInt64
    public init(maximumSourceBytes: UInt64 = 512 * 1024 * 1024,
                maximumExpandedBytes: UInt64 = 512 * 1024 * 1024,
                maximumSingleFileBytes: UInt64 = 256 * 1024 * 1024,
                maximumEntries: Int = 20_000,
                maximumCompressionRatio: UInt64 = 200) {
        self.maximumSourceBytes = maximumSourceBytes
        self.maximumExpandedBytes = maximumExpandedBytes
        self.maximumSingleFileBytes = maximumSingleFileBytes
        self.maximumEntries = maximumEntries
        self.maximumCompressionRatio = maximumCompressionRatio
    }
}

public struct ComponentStagedEntry: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable { case file, directory, symlink }
    public let relativePath: String
    public let kind: Kind
    public let size: UInt64
    public let sha256: String?
    public let source: String
    /// Archive link metadata only. Component never creates a filesystem symlink.
    public let linkTarget: String?
    public init(relativePath: String, kind: Kind, size: UInt64, sha256: String? = nil,
                source: String, linkTarget: String? = nil) {
        self.relativePath = relativePath; self.kind = kind; self.size = size
        self.sha256 = sha256; self.source = source; self.linkTarget = linkTarget
    }
}

/// Durable Component receipt. It records only files materialized beneath the private staging root.
public struct ComponentStagingManifest: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let requestID: UUID
    public let createdAt: Date
    public let entries: [ComponentStagedEntry]
    public let totalExpandedBytes: UInt64
    public let sourceCount: Int
}


public struct ComponentStagingReport: Codable, Equatable, Sendable {
    public let stagingRoot: URL
    public let manifestURL: URL
    public let requestID: UUID
    public let entries: [ComponentStagedEntry]
    public let totalExpandedBytes: UInt64
    public let diagnostics: [String]
    public init(stagingRoot: URL, entries: [ComponentStagedEntry], totalExpandedBytes: UInt64,
                diagnostics: [String], manifestURL: URL? = nil, requestID: UUID = UUID()) {
        self.stagingRoot = stagingRoot
        self.manifestURL = manifestURL ?? stagingRoot.appendingPathComponent("staging-manifest.plist")
        self.requestID = requestID; self.entries = entries
        self.totalExpandedBytes = totalExpandedBytes; self.diagnostics = diagnostics
    }
}

public enum ComponentStagingError: Error, LocalizedError, Equatable {
    case noInputs, sourceNotRegularOrDirectory(String), sourceLimit, expandedLimit
    case entryLimit, singleFileLimit(String), invalidZIP(String), unsupportedZIPFeature(String)
    case unsafePath(String), duplicatePath(String), unsupportedFilesystemEntry(String)
    case extractionFailed(String), destinationExists, inputChanged(String), securityScopeDenied(String)
    public var errorDescription: String? {
        switch self {
        case .noInputs: return "没有可暂存的组件输入"
        case .sourceNotRegularOrDirectory(let p): return "输入不是普通文件或目录：\(p)"
        case .sourceLimit: return "组件输入超过源文件大小限制"
        case .expandedLimit: return "组件展开总大小超过限制"
        case .entryLimit: return "组件条目数量超过限制"
        case .singleFileLimit(let p): return "单个组件超过大小限制：\(p)"
        case .invalidZIP(let s), .unsafePath(let s), .duplicatePath(let s),
             .unsupportedFilesystemEntry(let s), .extractionFailed(let s), .inputChanged(let s): return s
        case .unsupportedZIPFeature(let s): return "ZIP 使用暂不支持的特性：\(s)"
        case .destinationExists: return "暂存目标必须是一个全新的目录"
        case .securityScopeDenied(let path): return "无法取得文件安全访问权限：\(path)"
        }
    }
}

public protocol ComponentSafeStaging: Sendable {
    func stage(inputs: [URL], to destination: URL) throws -> ComponentStagingReport
    func stage(inputs: [URL], to destination: URL, requestID: UUID) throws -> ComponentStagingReport
    func stageWithSecurityScope(inputs: [URL], to destination: URL, requestID: UUID) throws -> ComponentStagingReport
}

public extension ComponentSafeStaging {
    func stage(inputs: [URL], to destination: URL, requestID: UUID) throws -> ComponentStagingReport {
        let report = try stage(inputs: inputs, to: destination)
        return ComponentStagingReport(stagingRoot: report.stagingRoot, entries: report.entries,
            totalExpandedBytes: report.totalExpandedBytes, diagnostics: report.diagnostics,
            manifestURL: report.manifestURL, requestID: requestID)
    }
    func stageWithSecurityScope(inputs: [URL], to destination: URL, requestID: UUID) throws -> ComponentStagingReport {
        try stage(inputs: inputs, to: destination, requestID: requestID)
    }
    /// Custom/test stagers may receive sandbox-local URLs that do not need an extension.
    /// The production stager overrides this to balance document-picker security scopes.
    func stageWithSecurityScope(inputs: [URL], to destination: URL) throws -> ComponentStagingReport {
        try stage(inputs: inputs, to: destination)
    }
}

/// Component Safe Stager. It never follows source symlinks, never materializes
/// archive links/special files, and writes entries beneath a fresh root using openat/O_NOFOLLOW.
public struct DefaultComponentSafeStager: ComponentSafeStaging, Sendable {
    public let limits: ComponentStagingLimits
    public init(limits: ComponentStagingLimits = .init()) { self.limits = limits }

    /// Acquires each security scope only for the copy/extraction window and balances every
    /// successful start call before returning. Analysis must consume the private staged copy.
    public func stageWithSecurityScope(inputs: [URL], to destination: URL) throws -> ComponentStagingReport {
        try stageWithSecurityScope(inputs: inputs, to: destination, requestID: UUID())
    }

    public func stageWithSecurityScope(inputs: [URL], to destination: URL, requestID: UUID) throws -> ComponentStagingReport {
        var acquired: [URL] = []
        for input in inputs {
            // A false return can mean the URL is already sandbox-local and needs no
            // extension. Do not treat that as denial; actual reads below remain the
            // authority. Balance only successful acquisitions.
            if Self.startScopedAccess(input) { acquired.append(input) }
        }
        defer { acquired.forEach { Self.stopScopedAccess($0) } }
        return try stage(inputs: inputs, to: destination, requestID: requestID)
    }

    /// Caller must already hold access to any security-scoped inputs. Prefer
    /// stageWithSecurityScope from document-picker entry points.
    public func stage(inputs: [URL], to destination: URL) throws -> ComponentStagingReport {
        try stage(inputs: inputs, to: destination, requestID: UUID())
    }

    public func stage(inputs: [URL], to destination: URL, requestID: UUID) throws -> ComponentStagingReport {
        guard !inputs.isEmpty else { throw ComponentStagingError.noInputs }
        let fm = FileManager.default
        guard !fm.fileExists(atPath: destination.path) else { throw ComponentStagingError.destinationExists }
        var sourceBytes: UInt64 = 0
        for input in inputs {
            let values = try input.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey, .isDirectoryKey, .fileSizeKey])
            guard values.isSymbolicLink != true else { throw ComponentStagingError.unsupportedFilesystemEntry("拒绝符号链接输入：\(input.path)") }
            guard values.isRegularFile == true || values.isDirectory == true else {
                throw ComponentStagingError.sourceNotRegularOrDirectory(input.path)
            }
            if values.isRegularFile == true {
                sourceBytes += UInt64(max(0, values.fileSize ?? 0))
                if sourceBytes > limits.maximumSourceBytes { throw ComponentStagingError.sourceLimit }
            }
        }
        // Count bytes again from the opened file descriptors during actual reads;
        // preflight metadata is only an early rejection hint, not the accounting source.
        sourceBytes = 0

        try fm.createDirectory(at: destination, withIntermediateDirectories: false)
        do {
            var entries: [ComponentStagedEntry] = []
            var expanded: UInt64 = 0
            var seen: [String: ComponentStagedEntry.Kind] = [:]
            for input in inputs {
                let values = try input.resourceValues(forKeys: [.isDirectoryKey])
                if values.isDirectory == true {
                    try stageDirectory(input, root: destination, entries: &entries,
                                       seen: &seen, expanded: &expanded, sourceBytes: &sourceBytes)
                } else if input.pathExtension.lowercased() == "zip" || Self.looksLikeZIP(input) {
                    let data = try readRegularFile(input, maximum: limits.maximumSourceBytes)
                    sourceBytes += UInt64(data.count)
                    guard sourceBytes <= limits.maximumSourceBytes else { throw ComponentStagingError.sourceLimit }
                    try stageZIP(data, sourceName: input.lastPathComponent, root: destination,
                                 entries: &entries, seen: &seen, expanded: &expanded)
                } else {
                    let name = try Self.safeRelativePath(input.lastPathComponent, directory: false)
                    try reserve(name, kind: .file, seen: &seen)
                    let data = try readRegularFile(input, maximum: limits.maximumSingleFileBytes)
                    sourceBytes += UInt64(data.count)
                    guard sourceBytes <= limits.maximumSourceBytes else { throw ComponentStagingError.sourceLimit }
                    try write(data, path: name, root: destination)
                    expanded += UInt64(data.count)
                    try checkExpanded(expanded)
                    entries.append(.init(relativePath: name, kind: .file, size: UInt64(data.count), sha256: SHA256Digest.hex(data), source: input.path))
                }
                if entries.count > limits.maximumEntries { throw ComponentStagingError.entryLimit }
            }
            let manifestURL = destination.appendingPathComponent("staging-manifest.plist")
            let manifest = ComponentStagingManifest(schemaVersion: 1, requestID: requestID,
                createdAt: Date(), entries: entries, totalExpandedBytes: expanded, sourceCount: inputs.count)
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            let manifestData = try encoder.encode(manifest)
            try manifestData.write(to: manifestURL, options: [.atomic])
            return .init(stagingRoot: destination, entries: entries, totalExpandedBytes: expanded,
                         diagnostics: ["Component Safe Stager", "SHA-256 已对每个落盘文件计算", "二进制 Property List 暂存清单已原子写入", "符号链接及特殊文件拒绝", "ZIP central directory 与 CRC-32 已验证", "暂存写入使用 openat/O_NOFOLLOW"],
                         manifestURL: manifestURL, requestID: requestID)
        } catch {
            try? fm.removeItem(at: destination)
            throw error
        }
    }

    private func stageDirectory(_ source: URL, root: URL, entries: inout [ComponentStagedEntry],
                                seen: inout [String: ComponentStagedEntry.Kind], expanded: inout UInt64,
                                sourceBytes: inout UInt64) throws {
        let fm = FileManager.default
        guard let enumerator = fm.enumerator(at: source, includingPropertiesForKeys: [.isSymbolicLinkKey, .isRegularFileKey, .isDirectoryKey, .fileSizeKey], options: []) else {
            throw ComponentStagingError.extractionFailed("无法枚举目录：\(source.path)")
        }
        while let item = enumerator.nextObject() as? URL {
            let values = try item.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey, .isDirectoryKey, .fileSizeKey])
            guard values.isSymbolicLink != true else { throw ComponentStagingError.unsupportedFilesystemEntry("目录内含符号链接：\(item.path)") }
            let relativeRaw = String(item.path.dropFirst(source.path.count)).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            let isDirectory = values.isDirectory == true
            let relative = try Self.safeRelativePath(relativeRaw, directory: isDirectory)
            if isDirectory {
                try reserve(relative, kind: .directory, seen: &seen)
                try writeDirectory(path: relative, root: root)
                entries.append(.init(relativePath: relative, kind: .directory, size: 0, sha256: nil, source: source.path))
            } else if values.isRegularFile == true {
                try reserve(relative, kind: .file, seen: &seen)
                let size = UInt64(max(0, values.fileSize ?? 0))
                guard size <= limits.maximumSingleFileBytes else { throw ComponentStagingError.singleFileLimit(relative) }
                sourceBytes += size
                guard sourceBytes <= limits.maximumSourceBytes else { throw ComponentStagingError.sourceLimit }
                let data = try readRegularFile(item, maximum: limits.maximumSingleFileBytes)
                guard UInt64(data.count) == size else { throw ComponentStagingError.inputChanged(item.path) }
                expanded += size; try checkExpanded(expanded)
                try write(data, path: relative, root: root)
                entries.append(.init(relativePath: relative, kind: .file, size: size, sha256: SHA256Digest.hex(data), source: source.path))
            } else {
                throw ComponentStagingError.unsupportedFilesystemEntry("拒绝设备、FIFO 或其他特殊文件：\(item.path)")
            }
            if entries.count > limits.maximumEntries { throw ComponentStagingError.entryLimit }
        }
    }

    private struct ZIPEntry {
        let path: String; let isDirectory: Bool; let method: UInt16
        let flags: UInt16; let crc: UInt32; let compressed: UInt32; let expanded: UInt32
        let localOffset: UInt32; let externalAttributes: UInt32; let centralStart: Int
    }

    private func stageZIP(_ data: Data, sourceName: String, root: URL,
                          entries: inout [ComponentStagedEntry], seen: inout [String: ComponentStagedEntry.Kind],
                          expanded: inout UInt64) throws {
        guard UInt64(data.count) <= limits.maximumSourceBytes else { throw ComponentStagingError.sourceLimit }
        let parsed = try parseZIP(data)
        for entry in parsed {
            if entry.isDirectory {
                try reserve(entry.path, kind: .directory, seen: &seen)
                try writeDirectory(path: entry.path, root: root)
                entries.append(.init(relativePath: entry.path, kind: .directory, size: 0, sha256: nil, source: sourceName))
            } else {
                try reserve(entry.path, kind: .file, seen: &seen)
                let bytes = try extractZIPEntry(entry, from: data)
                expanded += UInt64(bytes.count); try checkExpanded(expanded)
                try write(bytes, path: entry.path, root: root)
                entries.append(.init(relativePath: entry.path, kind: .file, size: UInt64(bytes.count), sha256: SHA256Digest.hex(bytes), source: sourceName))
            }
            if entries.count > limits.maximumEntries { throw ComponentStagingError.entryLimit }
        }
    }

    private func parseZIP(_ data: Data) throws -> [ZIPEntry] {
        guard data.count >= 22 else { throw ComponentStagingError.invalidZIP("ZIP 太短") }
        let lower = max(0, data.count - 65_557)
        var eocd: Int?
        if data.count >= 22 {
            for offset in stride(from: data.count - 22, through: lower, by: -1) {
                if read32(data, offset) == 0x06054b50 { eocd = offset; break }
            }
        }
        guard let end = eocd else { throw ComponentStagingError.invalidZIP("缺少 ZIP End Of Central Directory") }
        let disk = read16(data, end + 4), centralDisk = read16(data, end + 6)
        let diskCount = read16(data, end + 8), totalCount = read16(data, end + 10)
        let centralSize = read32(data, end + 12), centralOffset = read32(data, end + 16)
        let commentLength = Int(read16(data, end + 20))
        guard disk == 0, centralDisk == 0, diskCount == totalCount else { throw ComponentStagingError.unsupportedZIPFeature("分卷 ZIP") }
        guard totalCount != UInt16.max, centralSize != UInt32.max, centralOffset != UInt32.max else {
            throw ComponentStagingError.unsupportedZIPFeature("ZIP64 暂不支持；请使用标准非 ZIP64 ZIP")
        }
        guard end + 22 + commentLength == data.count else { throw ComponentStagingError.invalidZIP("EOCD 注释长度或尾部数据无效") }
        let start = Int(centralOffset), size = Int(centralSize)
        guard start >= 0, size >= 0, start + size == end, start + size <= data.count else {
            throw ComponentStagingError.invalidZIP("Central Directory 边界无效")
        }
        guard Int(totalCount) <= limits.maximumEntries else { throw ComponentStagingError.entryLimit }
        var cursor = start, result: [ZIPEntry] = [], names = Set<String>()
        var localRanges: [(start: Int, end: Int)] = []
        for _ in 0..<Int(totalCount) {
            guard cursor + 46 <= end, read32(data, cursor) == 0x02014b50 else {
                throw ComponentStagingError.invalidZIP("Central Directory 条目签名无效")
            }
            let madeBy = read16(data, cursor + 4)
            let flags = read16(data, cursor + 8), method = read16(data, cursor + 10)
            let crc = read32(data, cursor + 16), compressed = read32(data, cursor + 20)
            let uncompressed = read32(data, cursor + 24)
            let nameLen = Int(read16(data, cursor + 28)), extraLen = Int(read16(data, cursor + 30))
            let commentLen = Int(read16(data, cursor + 32)), diskStart = read16(data, cursor + 34)
            let external = read32(data, cursor + 38), local = read32(data, cursor + 42)
            let next = cursor + 46 + nameLen + extraLen + commentLen
            guard nameLen > 0, next <= end, diskStart == 0 else { throw ComponentStagingError.invalidZIP("Central Directory 字段越界或跨卷") }
            guard flags & 0x0001 == 0, flags & 0x0040 == 0, flags & 0x2000 == 0 else {
                throw ComponentStagingError.unsupportedZIPFeature("加密条目")
            }
            guard method == 0 || method == 8 else { throw ComponentStagingError.unsupportedZIPFeature("压缩方法 \(method)") }
            guard compressed != UInt32.max, uncompressed != UInt32.max, local != UInt32.max else {
                throw ComponentStagingError.unsupportedZIPFeature("ZIP64 条目")
            }
            let rawName = data.subdata(in: (cursor + 46)..<(cursor + 46 + nameLen))
            guard let decoded = String(data: rawName, encoding: .utf8) else { throw ComponentStagingError.invalidZIP("ZIP 文件名不是有效 UTF-8") }
            let directory = decoded.hasSuffix("/")
            let path = try Self.safeRelativePath(decoded, directory: directory)
            guard names.insert(path).inserted else { throw ComponentStagingError.duplicatePath(path) }
            // Unix host IDs are 3 (Unix) and 19 (OS X). Reject links and special files.
            let host = madeBy >> 8
            let unixMode = (external >> 16) & 0xF000
            if host == 3 || host == 19 {
                if unixMode != 0 && unixMode != 0x8000 && unixMode != 0x4000 {
                    throw ComponentStagingError.unsupportedFilesystemEntry("ZIP 包含符号链接或特殊文件：\(path)")
                }
                if unixMode == 0x4000 && !directory { throw ComponentStagingError.invalidZIP("目录属性与路径不一致：\(path)") }
                if unixMode == 0x8000 && directory { throw ComponentStagingError.invalidZIP("文件属性与路径不一致：\(path)") }
            }
            if directory && (compressed != 0 || uncompressed != 0) { throw ComponentStagingError.invalidZIP("目录条目包含数据：\(path)") }
            if !directory {
                guard UInt64(uncompressed) <= limits.maximumSingleFileBytes else { throw ComponentStagingError.singleFileLimit(path) }
                if uncompressed > 0 {
                    guard compressed > 0, UInt64(uncompressed) <= UInt64(compressed) * limits.maximumCompressionRatio else {
                        throw ComponentStagingError.expandedLimit
                    }
                }
            }
            let localOffset = Int(local)
            guard localOffset >= 0, localOffset + 30 <= start,
                  read32(data, localOffset) == 0x04034b50 else {
                throw ComponentStagingError.invalidZIP("Local Header 偏移无效：\(path)")
            }
            let localFlags = read16(data, localOffset + 6), localMethod = read16(data, localOffset + 8)
            let localCRC = read32(data, localOffset + 14), localCompressed = read32(data, localOffset + 18)
            let localExpanded = read32(data, localOffset + 22)
            let localNameLength = Int(read16(data, localOffset + 26)), localExtraLength = Int(read16(data, localOffset + 28))
            let localDataStart = localOffset + 30 + localNameLength + localExtraLength
            let localDataEnd = localDataStart + Int(compressed)
            guard localFlags == flags, localMethod == method, localDataStart >= localOffset,
                  localDataEnd >= localDataStart, localDataEnd <= start,
                  localDataStart <= data.count else {
                throw ComponentStagingError.invalidZIP("Local Header 数据范围无效：\(path)")
            }
            let localNameEnd = localOffset + 30 + localNameLength
            guard localNameEnd <= data.count,
                  let localName = String(data: data.subdata(in: (localOffset + 30)..<localNameEnd), encoding: .utf8),
                  localName == path || localName == path + "/" else {
                throw ComponentStagingError.invalidZIP("Local Header 文件名不一致：\(path)")
            }
            var localRecordEnd = localDataEnd
            if flags & 0x0008 == 0 {
                guard localCRC == crc, localCompressed == compressed, localExpanded == uncompressed else {
                    throw ComponentStagingError.invalidZIP("Local Header 尺寸或 CRC 与中央目录不一致：\(path)")
                }
            } else {
                // Validate the optional data descriptor and include it in overlap accounting.
                let hasSignature = localDataEnd + 4 <= start && read32(data, localDataEnd) == 0x08074b50
                let descriptorStart = localDataEnd + (hasSignature ? 4 : 0)
                let descriptorEnd = descriptorStart + 12
                guard descriptorEnd <= start, read32(data, descriptorStart) == crc,
                      read32(data, descriptorStart + 4) == compressed,
                      read32(data, descriptorStart + 8) == uncompressed else {
                    throw ComponentStagingError.invalidZIP("ZIP Data Descriptor 与中央目录不一致：\(path)")
                }
                localRecordEnd = descriptorEnd
            }
            localRanges.append((localOffset, localRecordEnd))
            result.append(.init(path: path, isDirectory: directory, method: method, flags: flags,
                                crc: crc, compressed: compressed, expanded: uncompressed,
                                localOffset: local, externalAttributes: external, centralStart: start))
            cursor = next
        }
        guard cursor == end else { throw ComponentStagingError.invalidZIP("Central Directory 存在未解析尾随数据") }
        let orderedRanges = localRanges.sorted { $0.start < $1.start }
        if orderedRanges.count > 1 {
            for index in 1..<orderedRanges.count where orderedRanges[index].start < orderedRanges[index - 1].end {
                throw ComponentStagingError.invalidZIP("ZIP 条目 Local Header/数据区域重叠")
            }
        }
        return result
    }

    private func extractZIPEntry(_ entry: ZIPEntry, from data: Data) throws -> Data {
        let offset = Int(entry.localOffset)
        guard offset >= 0, offset + 30 <= data.count, read32(data, offset) == 0x04034b50 else {
            throw ComponentStagingError.invalidZIP("Local File Header 无效：\(entry.path)")
        }
        let flags = read16(data, offset + 6), method = read16(data, offset + 8)
        let nameLen = Int(read16(data, offset + 26)), extraLen = Int(read16(data, offset + 28))
        guard flags == entry.flags, method == entry.method,
              offset + 30 + nameLen + extraLen <= data.count else {
            throw ComponentStagingError.invalidZIP("Local Header 与 Central Directory 不一致：\(entry.path)")
        }
        let localName = data.subdata(in: (offset + 30)..<(offset + 30 + nameLen))
        guard String(data: localName, encoding: .utf8) == entry.path ||
                String(data: localName, encoding: .utf8) == entry.path + "/" else {
            throw ComponentStagingError.invalidZIP("Local Header 文件名不一致：\(entry.path)")
        }
        let dataStart = offset + 30 + nameLen + extraLen
        let dataEnd = dataStart + Int(entry.compressed)
        guard dataEnd >= dataStart, dataEnd <= entry.centralStart else { throw ComponentStagingError.invalidZIP("压缩数据越界或覆盖 Central Directory：\(entry.path)") }
        let compressedData = data.subdata(in: dataStart..<dataEnd)
        let output: Data
        if entry.method == 0 {
            guard compressedData.count == Int(entry.expanded) else { throw ComponentStagingError.invalidZIP("Stored 条目长度不一致：\(entry.path)") }
            output = compressedData
        } else {
            output = try rawInflate(compressedData, limit: Int(entry.expanded))
            guard output.count == Int(entry.expanded) else { throw ComponentStagingError.invalidZIP("解压长度不一致：\(entry.path)") }
        }
        let crc = output.withUnsafeBytes { raw -> UInt32 in
            im_crc32(raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
        }
        guard crc == entry.crc else { throw ComponentStagingError.invalidZIP("CRC-32 校验失败：\(entry.path)") }
        return output
    }

    private func rawInflate(_ input: Data, limit: Int) throws -> Data {
        var output: UnsafeMutablePointer<UInt8>?, outputSize = 0
        let rc = input.withUnsafeBytes { raw in
            im_inflate_raw(raw.bindMemory(to: UInt8.self).baseAddress, raw.count,
                           limit, &output, &outputSize)
        }
        guard rc == 0, let pointer = output else { throw ComponentStagingError.invalidZIP("DEFLATE 解压失败（\(rc)）") }
        return Data(bytesNoCopy: pointer, count: outputSize, deallocator: .custom { buffer, _ in im_decompress_free(buffer) })
    }

    private func reserve(_ path: String, kind: ComponentStagedEntry.Kind, seen: inout [String: ComponentStagedEntry.Kind]) throws {
        let key = Self.collisionKey(path)
        guard seen[key] == nil else { throw ComponentStagingError.duplicatePath(path) }
        // Treat case/Unicode-normalization variants as the same path: the staging
        // volume may be case-insensitive even when the source archive is not.
        let parts = path.split(separator: "/").map(String.init)
        if parts.count > 1 {
            for index in 1..<parts.count {
                let parent = parts.prefix(index).joined(separator: "/")
                if let parentKind = seen[Self.collisionKey(parent)], parentKind != .directory {
                    throw ComponentStagingError.duplicatePath("文件/目录路径冲突：\(parent)")
                }
            }
        }
        if kind == .file {
            let prefix = key + "/"
            if seen.keys.contains(where: { $0.hasPrefix(prefix) }) {
                throw ComponentStagingError.duplicatePath("文件与子路径冲突：\(path)")
            }
        }
        seen[key] = kind
    }

    private static func collisionKey(_ path: String) -> String {
        path.precomposedStringWithCanonicalMapping.lowercased(with: Locale(identifier: "en_US_POSIX"))
    }

    private func readRegularFile(_ url: URL, maximum: UInt64) throws -> Data {
        var output: UnsafeMutablePointer<UInt8>?, outputSize = 0
        let rc = url.path.withCString { path in
            im_read_regular_file_nofollow(path, Int(maximum), &output, &outputSize)
        }
        guard rc == 0, let pointer = output else {
            throw ComponentStagingError.inputChanged("拒绝非普通文件、符号链接或读取期间发生变化：\(url.path)（\(rc)）")
        }
        return Data(bytesNoCopy: pointer, count: outputSize, deallocator: .custom { buffer, _ in im_decompress_free(buffer) })
    }

    private func write(_ data: Data, path: String, root: URL) throws {
        let rc = data.withUnsafeBytes { raw in
            path.withCString { p in
                root.path.withCString { r in
                    im_safe_write_entry(r, p, raw.bindMemory(to: UInt8.self).baseAddress,
                                        raw.count, 0o644, 0)
                }
            }
        }
        guard rc == 0 else { throw ComponentStagingError.extractionFailed("安全写入失败（\(rc)）：\(path)") }
        let stagedURL = root.appendingPathComponent(path)
        let readBack = try SHA256Digest.fileHex(at: stagedURL)
        guard readBack.byteCount == UInt64(data.count), readBack.digest == SHA256Digest.hex(data) else {
            throw ComponentStagingError.inputChanged("暂存写入后 SHA-256/长度复验失败：\(path)")
        }
    }

    private func writeDirectory(path: String, root: URL) throws {
        let rc = path.withCString { p in root.path.withCString { r in im_safe_write_entry(r, p, nil, 0, 0o755, 1) } }
        guard rc == 0 else { throw ComponentStagingError.extractionFailed("安全创建目录失败（\(rc)）：\(path)") }
    }

    private func checkExpanded(_ size: UInt64) throws {
        guard size <= limits.maximumExpandedBytes else { throw ComponentStagingError.expandedLimit }
    }

    private static func safeRelativePath(_ raw: String, directory: Bool) throws -> String {
        guard !raw.isEmpty, !raw.hasPrefix("/"), !raw.contains("\\"), !raw.contains("\0"),
              !raw.hasPrefix("~"), !raw.contains(":" ) else { throw ComponentStagingError.unsafePath(raw) }
        let trimmed = directory ? String(raw.dropLast(raw.hasSuffix("/") ? 1 : 0)) : raw
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard !parts.isEmpty, parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            throw ComponentStagingError.unsafePath(raw)
        }
        return parts.joined(separator: "/")
    }

    private static func startScopedAccess(_ url: URL) -> Bool {
        #if os(iOS) || os(macOS)
        return url.startAccessingSecurityScopedResource()
        #else
        return true
        #endif
    }
    private static func stopScopedAccess(_ url: URL) {
        #if os(iOS) || os(macOS)
        url.stopAccessingSecurityScopedResource()
        #endif
    }

    private static func looksLikeZIP(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let bytes = (try? handle.read(upToCount: 4)) ?? nil
        return bytes == Data([0x50, 0x4B, 0x03, 0x04]) || bytes == Data([0x50, 0x4B, 0x05, 0x06])
    }

    private func read16(_ data: Data, _ offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }
    private func read32(_ data: Data, _ offset: Int) -> UInt32 {
        UInt32(data[offset]) | (UInt32(data[offset + 1]) << 8) |
        (UInt32(data[offset + 2]) << 16) | (UInt32(data[offset + 3]) << 24)
    }
}
