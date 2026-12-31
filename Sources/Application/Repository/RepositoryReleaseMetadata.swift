import Foundation

public struct RepositoryIndexChecksum: Equatable, Sendable {
    public let path: String
    /// Component owning this index; empty for flat repositories.
    public let component: String
    public let size: Int64
    public let sha256: String
}

public struct RepositoryReleaseMetadata: Equatable, Sendable {
    public let fields: [String: String]
    public let checksums: [String: RepositoryIndexChecksum]
    public let signedContent: Data

    public func preferredPackagesIndexes(architecture: String?, distribution: String, components: [String]) throws -> [RepositoryIndexChecksum] {
        let candidates = ["Packages.xz", "Packages.zst", "Packages.bz2", "Packages.gz", "Packages"]
        let arch = architecture ?? "iphoneos-arm64"
        let aliases: [String] = {
            switch arch {
            case "arm64", "arm64e", "iphoneos-arm64": return ["arm64", "iphoneos-arm64"]
            case "arm", "iphoneos-arm": return ["arm", "iphoneos-arm"]
            default: return [arch]
            }
        }()
        if distribution.isEmpty {
            return [try preferredPackagesIndex(architecture: architecture)]
        }
        let selectedComponents = components.isEmpty ? ["main"] : components
        var selected: [RepositoryIndexChecksum] = []
        for component in selectedComponents {
            guard component.range(of: "^[A-Za-z0-9._+/-]+$", options: .regularExpression) != nil,
                  !component.hasPrefix("/"), !component.split(separator: "/").contains("..") else {
                throw RepositoryRefreshError.invalidRelease
            }
            var match: RepositoryIndexChecksum?
            for filename in candidates where match == nil {
                match = checksums.values.first { entry in
                    let path = entry.path
                    return aliases.contains(where: { path == component + "/binary-\($0)/" + filename })
                }
            }
            if match == nil {
                for filename in candidates where match == nil {
                    match = checksums.values.first { entry in
                        entry.path == component + "/binary-all/" + filename
                    }
                }
            }
            guard let match else { throw RepositoryRefreshError.noPackagesIndex }
            selected.append(RepositoryIndexChecksum(path: match.path, component: component, size: match.size, sha256: match.sha256))
        }
        guard !selected.isEmpty else { throw RepositoryRefreshError.noPackagesIndex }
        return selected
    }

    public func preferredPackagesIndex(architecture: String? = nil) throws -> RepositoryIndexChecksum {
        let candidates = ["Packages.xz", "Packages.zst", "Packages.bz2", "Packages.gz", "Packages"]
        let entries = checksums.values.filter { candidates.contains(URL(fileURLWithPath: $0.path).lastPathComponent) }.sorted { $0.path < $1.path }
        for name in candidates {
            let matching = entries.filter { URL(fileURLWithPath: $0.path).lastPathComponent == name }
            if let architecture {
                let aliases = ["arm64", "arm64e"].contains(architecture) ? ["arm64", "iphoneos-arm64"] : architecture == "arm" ? ["arm", "iphoneos-arm"] : [architecture]
                if let match = matching.first(where: { entry in aliases.contains(where: { entry.path.contains("binary-\($0)/") }) }) { return match }
            }
            if let universal = matching.first(where: { $0.path.contains("binary-all/") }) { return universal }
        }
        for name in candidates {
            if let flat = entries.first(where: { URL(fileURLWithPath: $0.path).lastPathComponent == name && !$0.path.contains("/") }) { return flat }
        }
        if entries.count == 1, let only = entries.first, !only.path.contains("/") { return only }
        throw RepositoryRefreshError.noPackagesIndex
    }
}

public enum RepositoryRefreshError: Error, LocalizedError, Equatable {
    case invalidURL, network(String), responseStatus(Int), responseTooLarge, missingTrustKey, missingTrustFingerprint, invalidSignature
    case invalidRelease, expiredRelease, noPackagesIndex, checksumMismatch, decompressionFailed, invalidIndex
    case missingGPGV, invalidKeyring, keyringChanged, invalidSignerFingerprint, persistence(String)
    public var errorDescription: String? {
        switch self {
        case .invalidURL: return "软件源地址无效。"
        case .network(let value): return "软件源网络请求失败：\(value)"
        case .responseStatus(let code): return "软件源服务器返回 HTTP \(code)。"
        case .responseTooLarge: return "软件源响应超过安全大小限制。"
        case .missingTrustKey: return "该软件源尚未配置独立信任密钥。"
        case .missingTrustFingerprint: return "该软件源尚未固定仓库公布的完整 OpenPGP 签名者指纹。"
        case .invalidSignature: return "软件源 Release 签名验证失败。"
        case .invalidRelease: return "Release 元数据格式无效。"
        case .expiredRelease: return "软件源 Release 已过期。"
        case .noPackagesIndex: return "Release 未提供受 SHA-256 保护的 Packages 索引。"
        case .checksumMismatch: return "Packages 索引与 Release 中的 SHA-256 或大小不一致。"
        case .decompressionFailed: return "Packages 索引解压失败或超过输出限制。"
        case .invalidIndex: return "Packages 索引解析失败。"
        case .missingGPGV: return "找不到受信任的 gpgv 验签程序。"
        case .invalidKeyring: return "软件源信任密钥文件无效。"
        case .keyringChanged: return "刷新期间软件源信任密钥发生变化，本次结果已丢弃。"
        case .invalidSignerFingerprint: return "Release 签名者指纹与该软件源固定的信任指纹不匹配。"
        case .persistence(let value): return "保存软件源索引失败：\(value)"
        }
    }
}

public struct RepositoryReleaseMetadataParser: Sendable {
    public init() {}

    public func parse(_ data: Data, clearSigned: Bool) throws -> RepositoryReleaseMetadata {
        let content: Data
        if clearSigned {
            guard let text = String(data: data, encoding: .utf8),
                  text.hasPrefix("-----BEGIN PGP SIGNED MESSAGE-----") else { throw RepositoryRefreshError.invalidRelease }
            let lines = text.components(separatedBy: .newlines)
            guard let headerEnd = lines.firstIndex(of: ""),
                  let signatureStart = lines.firstIndex(where: { $0.hasPrefix("-----BEGIN PGP SIGNATURE-----") }),
                  headerEnd < signatureStart else { throw RepositoryRefreshError.invalidRelease }
            let payload = lines[(headerEnd + 1)..<signatureStart].map { line -> String in
                line.hasPrefix("- ") ? String(line.dropFirst(2)) : line
            }.joined(separator: "\n")
            content = Data(payload.utf8)
        } else { content = data }

        guard let text = String(data: content, encoding: .utf8) else { throw RepositoryRefreshError.invalidRelease }
        var fields: [String: String] = [:]
        var checksums: [String: RepositoryIndexChecksum] = [:]
        var inSHA256 = false
        var sawSHA256 = false
        for line in text.components(separatedBy: .newlines) {
            if line.isEmpty { inSHA256 = false; continue }
            if line.first == " " || line.first == "\t" {
                guard inSHA256 else { continue }
                let parts = line.split(whereSeparator: \.isWhitespace)
                guard parts.count == 3, parts[0].range(of: "^[a-fA-F0-9]{64}$", options: .regularExpression) != nil,
                      let size = Int64(parts[1]), size > 0 else { throw RepositoryRefreshError.invalidRelease }
                var path = String(parts[2])
                if path.hasPrefix("./") { path = String(path.dropFirst(2)) }
                guard !path.isEmpty, !path.hasPrefix("/"), !path.contains("\\"),
                      path.range(of: "^[A-Za-z0-9._+~/-]+$", options: .regularExpression) != nil,
                      path.split(separator: "/", omittingEmptySubsequences: false).allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { throw RepositoryRefreshError.invalidRelease }
                guard checksums[path] == nil else { throw RepositoryRefreshError.invalidRelease }
                let entry = RepositoryIndexChecksum(path: path, component: "", size: size, sha256: parts[0].lowercased())
                checksums[path] = entry
                continue
            }
            guard let colon = line.firstIndex(of: ":"), colon != line.startIndex else { throw RepositoryRefreshError.invalidRelease }
            let key = String(line[..<colon])
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            let normalized = key.lowercased()
            if normalized == "sha256" { guard !sawSHA256 else { throw RepositoryRefreshError.invalidRelease }; sawSHA256 = true; inSHA256 = true; continue }
            inSHA256 = false
            guard fields[normalized] == nil else { throw RepositoryRefreshError.invalidRelease }
            fields[normalized] = value
        }
        guard sawSHA256, !checksums.isEmpty else { throw RepositoryRefreshError.invalidRelease }
        if let validUntil = fields["valid-until"] {
            guard let date = Self.parseDate(validUntil) else { throw RepositoryRefreshError.invalidRelease }
            if date < Date() { throw RepositoryRefreshError.expiredRelease }
        }
        guard sawSHA256, !checksums.isEmpty else { throw RepositoryRefreshError.invalidRelease }
        return RepositoryReleaseMetadata(fields: fields, checksums: checksums, signedContent: content)
    }

    private static func parseDate(_ value: String) -> Date? {
        let formatter = DateFormatter(); formatter.locale = Locale(identifier: "en_US_POSIX"); formatter.timeZone = TimeZone(secondsFromGMT: 0)
        for format in ["EEE, dd MMM yyyy HH:mm:ss z", "EEE, dd MMM yyyy HH:mm:ss 'UTC'"] {
            formatter.dateFormat = format
            if let date = formatter.date(from: value) { return date }
        }
        return nil
    }
}
