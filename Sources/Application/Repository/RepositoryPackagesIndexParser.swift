import Foundation
public enum RepositoryIndexParsingError: Error, LocalizedError, Equatable {
    case invalidUTF8
    case malformedField(line: Int)
    case duplicateField(String)
    case missingField(String)
    case invalidPackageIdentifier
    case invalidVersion
    case invalidArchitecture
    case invalidFilename
    case invalidSize
    case invalidSHA256
    case invalidRepositoryURL

    public var errorDescription: String? {
        switch self {
        case .invalidUTF8: return "软件源 Packages 索引不是有效 UTF-8。"
        case .malformedField(let line): return "Packages 索引第 \(line) 行格式错误。"
        case .duplicateField(let field): return "软件包索引包含重复字段：\(field)。"
        case .missingField(let field): return "软件包索引缺少必需字段：\(field)。"
        case .invalidPackageIdentifier: return "软件包 ID 不符合 Debian Package 格式。"
        case .invalidVersion: return "软件包版本为空或格式无效。"
        case .invalidArchitecture: return "软件包架构为空。"
        case .invalidFilename: return "软件包下载路径无效或越界。"
        case .invalidSize: return "软件包大小无效。"
        case .invalidSHA256: return "软件包 SHA-256 缺失或格式无效。"
        case .invalidRepositoryURL: return "软件源地址无效。"
        }
    }
}

/// Parses Debian control-file stanzas used by APT Packages indices.
/// Unknown fields are ignored; duplicate fields and unsafe download paths fail closed.
public struct RepositoryPackagesIndexParser: Sendable {
    public init() {}

    public func parse(_ data: Data, repository: RepositoryRecord, component: String = "",
                      trust: RepositoryPackageTrust = .unknown) throws -> [RepositoryPackageRecord] {
        guard let text = String(data: data, encoding: .utf8) else { throw RepositoryIndexParsingError.invalidUTF8 }
        guard let baseURL = URL(string: repository.baseURL), let scheme = baseURL.scheme?.lowercased(),
              ["https", "http"].contains(scheme), baseURL.host != nil else { throw RepositoryIndexParsingError.invalidRepositoryURL }
        let stanzas = try parseStanzas(text)
        return try stanzas.map { fields in
            func required(_ key: String) throws -> String {
                guard let value = fields[key], !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw RepositoryIndexParsingError.missingField(key)
                }
                return value.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let package = try required("Package")
            guard package.range(of: "^[a-z0-9][a-z0-9+.-]+$", options: .regularExpression) != nil else { throw RepositoryIndexParsingError.invalidPackageIdentifier }
            let version = try required("Version")
            guard !version.contains("\n"), !version.contains("\r") else { throw RepositoryIndexParsingError.invalidVersion }
            let architecture = try required("Architecture")
            guard architecture.range(of: "^[A-Za-z0-9][A-Za-z0-9_-]*$", options: .regularExpression) != nil else { throw RepositoryIndexParsingError.invalidArchitecture }
            let filename = try required("Filename")
            let normalizedFilename = filename.hasPrefix("./") ? String(filename.dropFirst(2)) : filename
            let filenameParts = normalizedFilename.split(separator: "/", omittingEmptySubsequences: false)
            guard !filename.hasPrefix("/"), !filename.contains("\\"), URL(string: filename)?.scheme == nil,
                  filename.range(of: "^[A-Za-z0-9._+~/-]+$", options: .regularExpression) != nil,
                  !filenameParts.isEmpty, filenameParts.allSatisfy({ !$0.isEmpty && $0 != ".." && $0 != "." }) else {
                throw RepositoryIndexParsingError.invalidFilename
            }
            guard let size = Int64(try required("Size")), size > 0 else { throw RepositoryIndexParsingError.invalidSize }
            let digest = try required("SHA256").lowercased()
            guard digest.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else { throw RepositoryIndexParsingError.invalidSHA256 }
            let directoryBase: URL
            if baseURL.absoluteString.hasSuffix("/") { directoryBase = baseURL }
            else if let normalizedBase = URL(string: baseURL.absoluteString + "/") { directoryBase = normalizedBase }
            else { throw RepositoryIndexParsingError.invalidFilename }
            guard let packageURL = URL(string: normalizedFilename, relativeTo: directoryBase)?.absoluteURL,
                  packageURL.host?.lowercased() == baseURL.host?.lowercased(), packageURL.scheme == baseURL.scheme,
                  packageURL.path.hasPrefix(directoryBase.path) else { throw RepositoryIndexParsingError.invalidFilename }
            let dependency = fields["Depends"]
            let additionalRelationships = ["Pre-Depends", "Conflicts", "Breaks", "Replaces"].compactMap { key -> String? in
                guard let value = fields[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else { return nil }
                return "\(key): \(value)"
            }
            let relationshipMetadata = ([dependency].compactMap { $0 } + additionalRelationships).joined(separator: "\n")
            return RepositoryPackageRecord(repositoryID: repository.id, repositoryName: repository.name,
                packageIdentifier: package, name: fields["Name"], version: version, architecture: architecture, component: component,
                section: fields["Section"], maintainer: fields["Maintainer"], author: fields["Author"],
                description: fields["Description"], filename: filename, size: size, sha256: digest,
                depends: relationshipMetadata.isEmpty ? nil : relationshipMetadata, homepage: fields["Homepage"], icon: fields["Icon"], installedSize: fields["Installed-Size"].flatMap(Int64.init), sourceURL: packageURL, trust: trust)
        }
    }

    private func parseStanzas(_ text: String) throws -> [[String: String]] {
        var result: [[String: String]] = []
        var fields: [String: String] = [:]
        var currentKey: String?
        for (offset, rawLine) in text.components(separatedBy: .newlines).enumerated() {
            if rawLine.isEmpty {
                if !fields.isEmpty { result.append(fields); fields = [:] }
                currentKey = nil
                continue
            }
            if rawLine.first == " " || rawLine.first == "\t" {
                guard let key = currentKey else { throw RepositoryIndexParsingError.malformedField(line: offset + 1) }
                fields[key, default: ""] += "\n" + String(rawLine.dropFirst())
                continue
            }
            guard let colon = rawLine.firstIndex(of: ":"), colon != rawLine.startIndex else {
                throw RepositoryIndexParsingError.malformedField(line: offset + 1)
            }
            let key = String(rawLine[..<colon])
            guard key.range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil else {
                throw RepositoryIndexParsingError.malformedField(line: offset + 1)
            }
            guard fields[key] == nil else { throw RepositoryIndexParsingError.duplicateField(key) }
            let valueStart = rawLine.index(after: colon)
            let value = rawLine[valueStart...].drop(while: { $0 == " " || $0 == "\t" })
            fields[key] = String(value)
            currentKey = key
        }
        if !fields.isEmpty { result.append(fields) }
        return result
    }
}
