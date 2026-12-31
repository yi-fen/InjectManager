import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public protocol FilterPlistConfigurationAdapting: Sendable {
    func inspect(sourceURL: URL) throws -> FilterPlistInspection
    func prepare(sourceURL: URL, enabledBundleIdentifiers: [String], outputURL: URL,
                 expectedSourceSHA256: String?) throws -> (sourceSHA256: String, outputSHA256: String)
}

/// Compiles a static loader allowlist into the existing Filter.plist. It never touches
/// Dylib payloads or adds a target-process hook. A top-level InjectManager marker keeps
/// the original Bundles allowlist available to E8 scans after the active allowlist is
/// narrowed to zero or to selected APPs. Mixed predicates are refused.
public protocol TrustedFilterPlistConfigurationAdapting: FilterPlistConfigurationAdapting {
    func inspect(sourceURL: URL, trustedBaseline: FilterPolicyBaseline?) throws -> FilterPlistInspection
    func prepare(sourceURL: URL, enabledBundleIdentifiers: [String], outputURL: URL,
                 expectedSourceSHA256: String?, trustedBaseline: FilterPolicyBaseline) throws -> (sourceSHA256: String, outputSHA256: String)
}

public struct PropertyListFilterConfigurationAdapter: TrustedFilterPlistConfigurationAdapting, Sendable {
    public init() {}

    public func inspect(sourceURL: URL) throws -> FilterPlistInspection {
        try inspect(sourceURL: sourceURL, trustedBaseline: nil)
    }

    public func inspect(sourceURL: URL, trustedBaseline: FilterPolicyBaseline?) throws -> FilterPlistInspection {
        let data = try readSource(sourceURL)
        guard let root = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
              let filter = root["Filter"] as? [String: Any], let currentBundles = filter["Bundles"] as? [String] else {
            throw CompatibilityConfigurationError.noFilterPlist(sourceURL.path)
        }
        let sourceDigest = SHA256Digest.hex(data)
        let canonicalPath = sourceURL.standardizedFileURL.path
        let originalBundles: [String]
        if let marker = root["InjectManagerFilterPolicy"] as? [String: Any] {
            guard let trustedBaseline,
                  trustedBaseline.canonicalPath == canonicalPath,
                  (marker["SchemaVersion"] as? Int) == 2,
                  let savedOriginal = marker["OriginalBundles"] as? [String],
                  let savedApplied = marker["AppliedBundles"] as? [String],
                  let savedDigest = marker["OriginalFilterSHA256"] as? String,
                  savedDigest.caseInsensitiveCompare(trustedBaseline.originalFilterSHA256) == .orderedSame,
                  savedOriginal == trustedBaseline.originalBundles,
                  Set(savedApplied.map { $0.lowercased() }) == Set(currentBundles.map { $0.lowercased() }) else {
                throw CompatibilityConfigurationError.sourceChanged("Filter marker 缺少独立 E8 基线认证或与 E8 基线/当前 Bundles 不一致；拒绝信任 Plist 自带恢复数据")
            }
            originalBundles = trustedBaseline.originalBundles
        } else if let trustedBaseline {
            // A marker disappearing after InjectManager has claimed this Filter is an
            // external edit. Only an exact restoration of the original bytes is accepted.
            guard trustedBaseline.canonicalPath == canonicalPath,
                  sourceDigest == trustedBaseline.originalFilterSHA256,
                  currentBundles == trustedBaseline.originalBundles else {
                throw CompatibilityConfigurationError.sourceChanged("Filter 基线标记被移除或文件已被外部替换；需要人工重新核验")
            }
            originalBundles = trustedBaseline.originalBundles
        } else {
            originalBundles = currentBundles
        }
        let keys = filter.keys.sorted()
        return FilterPlistInspection(sourceSHA256: sourceDigest, filterKeys: keys,
            hasBundlesPredicate: true, hasOnlyBundlesPredicate: keys.count == 1 && keys.first == "Bundles",
            originalFilterBundleIdentifiers: originalBundles)
    }

    public func prepare(sourceURL: URL, enabledBundleIdentifiers: [String], outputURL: URL,
                        expectedSourceSHA256: String? = nil) throws -> (sourceSHA256: String, outputSHA256: String) {
        let inspection = try inspect(sourceURL: sourceURL)
        let baseline = FilterPolicyBaseline(canonicalPath: sourceURL.standardizedFileURL.path,
            originalFilterSHA256: inspection.sourceSHA256, originalBundles: inspection.originalFilterBundleIdentifiers)
        return try prepare(sourceURL: sourceURL, enabledBundleIdentifiers: enabledBundleIdentifiers,
            outputURL: outputURL, expectedSourceSHA256: expectedSourceSHA256, trustedBaseline: baseline)
    }

    public func prepare(sourceURL: URL, enabledBundleIdentifiers: [String], outputURL: URL,
                        expectedSourceSHA256: String? = nil,
                        trustedBaseline: FilterPolicyBaseline) throws -> (sourceSHA256: String, outputSHA256: String) {
        let sourceData = try readSource(sourceURL)
        guard sourceData.count <= 4 * 1024 * 1024 else { throw CompatibilityConfigurationError.unsupportedFilterSchema("Plist 超过 4 MiB 安全上限") }
        let sourceDigest = SHA256Digest.hex(sourceData)
        if let expectedSourceSHA256, sourceDigest != expectedSourceSHA256.lowercased() {
            throw CompatibilityConfigurationError.sourceChanged(sourceURL.path)
        }
        let inspection = try inspect(sourceURL: sourceURL, trustedBaseline: trustedBaseline)
        guard let root = try PropertyListSerialization.propertyList(from: sourceData, options: [], format: nil) as? [String: Any],
              var filter = root["Filter"] as? [String: Any], filter["Bundles"] is [String] else {
            throw CompatibilityConfigurationError.noFilterPlist(sourceURL.path)
        }
        guard filter.keys.count == 1, filter.keys.contains("Bundles") else {
            throw CompatibilityConfigurationError.unsupportedFilterSchema(filter.keys.sorted().joined(separator: ", "))
        }
        let normalizedEnabled = Array(Set(enabledBundleIdentifiers.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })).sorted()
        let baselineAllowed = Set(trustedBaseline.originalBundles.map { $0.lowercased() })
        guard Set(normalizedEnabled).isSubset(of: baselineAllowed) else {
            throw CompatibilityConfigurationError.sourceChanged("编译结果试图扩大 E8 原始 Filter 白名单")
        }
        filter["Bundles"] = normalizedEnabled
        var outputRoot = root
        outputRoot["Filter"] = filter
        outputRoot["InjectManagerFilterPolicy"] = [
            "SchemaVersion": 2,
            "OriginalBundles": trustedBaseline.originalBundles,
            "AppliedBundles": normalizedEnabled,
            "OriginalFilterSHA256": trustedBaseline.originalFilterSHA256,
            "Generator": "InjectManager",
            "GeneratorVersion": "0.1.0-Build67"
        ]
        let outputData = try PropertyListSerialization.data(fromPropertyList: outputRoot, format: .xml, options: 0)
        try FileManager.default.createDirectory(at: outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try outputData.write(to: outputURL, options: .atomic)
        _ = inspection
        return (sourceDigest, SHA256Digest.hex(outputData))
    }

    private func readSource(_ sourceURL: URL) throws -> Data {
        // Open the final component without following a symlink, then validate and read
        // through the same descriptor. This closes the resourceValues -> FileHandle TOCTOU.
        let descriptor = sourceURL.path.withCString { path in
            open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        }
        guard descriptor >= 0 else { throw CompatibilityConfigurationError.noFilterPlist(sourceURL.path) }
        defer { _ = close(descriptor) }

        var metadata = stat()
        guard fstat(descriptor, &metadata) == 0,
              (metadata.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
              metadata.st_size >= 0, metadata.st_size <= 4 * 1024 * 1024 else {
            throw CompatibilityConfigurationError.unsupportedFilterSchema("Filter 输入不是普通文件或超过 4 MiB")
        }
        var data = Data()
        data.reserveCapacity(Int(metadata.st_size))
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(descriptor, &buffer, buffer.count)
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                throw CompatibilityConfigurationError.noFilterPlist(sourceURL.path)
            }
            guard data.count + count <= 4 * 1024 * 1024 else {
                throw CompatibilityConfigurationError.unsupportedFilterSchema("Filter 输入超过 4 MiB 安全上限")
            }
            data.append(contentsOf: buffer.prefix(count))
        }
        return data
    }
}