import Foundation

/// Read-only filesystem evidence adapter. It is deliberately confined to the configured
/// Managed injection root and rejects symlinks/non-regular files before hashing.
public struct ManagedDeploymentFileEvidenceAdapter: ManagedDeploymentFileEvidenceProviding, Sendable {
    private let allowedRoot: URL
    public init(allowedRoot: URL) { self.allowedRoot = allowedRoot.standardizedFileURL.resolvingSymlinksInPath() }

    public func sha256ByDestination(paths: [String]) async throws -> [String: String] {
        var result: [String: String] = [:]
        for rawPath in paths {
            let candidate = URL(fileURLWithPath: rawPath).standardizedFileURL
            guard candidate.path.hasPrefix(allowedRoot.path.hasSuffix("/") ? allowedRoot.path : allowedRoot.path + "/"),
                  candidate.path == rawPath else {
                throw ManagedFileEvidenceError.pathOutsideManagedRoot(rawPath)
            }
            var cursor = candidate
            while cursor.path != allowedRoot.path {
                let values = try cursor.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey])
                guard values.isSymbolicLink != true else { throw ManagedFileEvidenceError.symbolicLink(rawPath) }
                cursor.deleteLastPathComponent()
                guard cursor.path.hasPrefix(allowedRoot.path) else { throw ManagedFileEvidenceError.pathOutsideManagedRoot(rawPath) }
            }
            let values = try candidate.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true else {
                throw ManagedFileEvidenceError.notRegularFile(rawPath)
            }
            result[rawPath] = try SHA256Digest.fileHex(at: candidate).digest
        }
        return result
    }
}

public enum ManagedFileEvidenceError: Error, LocalizedError, Sendable {
    case pathOutsideManagedRoot(String), symbolicLink(String), notRegularFile(String)
    public var errorDescription: String? {
        switch self {
        case .pathOutsideManagedRoot(let path): return "对账路径超出 Managed 注入目录：\(path)"
        case .symbolicLink(let path): return "对账路径包含符号链接：\(path)"
        case .notRegularFile(let path): return "对账目标不是普通文件或已缺失：\(path)"
        }
    }
}
