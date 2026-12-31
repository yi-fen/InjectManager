import Foundation

public enum E1InputKind: String, Codable, Sendable {
    case deb, unverifiedDEB, zip, dylib, filterPlist, propertyList
    case machO, dyldSharedCache, applicationBundle, frameworkBundle, bundleDirectory
    case directory, genericArchive, unknown
}
public struct E1StagedInputFile: Codable, Equatable, Sendable {
    public let originalName: String
    public let relativePath: String
    public let kind: E1InputKind
    public let byteCount: UInt64
    public let sha256: String
    /// Number of filesystem entries represented by this input (including empty directories).
    public let entryCount: Int?
    /// Canonical digest over relative paths, entry kinds, sizes and file SHA-256 values for directory inputs.
    public let directoryEvidenceSHA256: String?
    public init(originalName: String, relativePath: String, kind: E1InputKind, byteCount: UInt64,
                sha256: String, entryCount: Int? = nil, directoryEvidenceSHA256: String? = nil) {
        self.originalName = originalName; self.relativePath = relativePath; self.kind = kind
        self.byteCount = byteCount; self.sha256 = sha256
        self.entryCount = entryCount; self.directoryEvidenceSHA256 = directoryEvidenceSHA256
    }
}

public struct E1RepositorySourceProvenance: Codable, Equatable, Sendable {
    public let repositoryIdentifier: String
    public let repositoryName: String
    public let component: String
    public let packageIdentifier: String
    public let version: String
    public let architecture: String
    public let filename: String
    public let size: Int64
    public let sha256: String
    public let downloadURL: String
    public let trust: RepositoryPackageTrust
    public init(repositoryPackage: RepositoryPackageRecord) {
        repositoryIdentifier = repositoryPackage.repositoryID.uuidString
        repositoryName = repositoryPackage.repositoryName
        component = repositoryPackage.component
        packageIdentifier = repositoryPackage.packageIdentifier
        version = repositoryPackage.version
        architecture = repositoryPackage.architecture
        filename = repositoryPackage.filename
        size = repositoryPackage.size
        sha256 = repositoryPackage.sha256.lowercased()
        downloadURL = repositoryPackage.sourceURL.absoluteString
        trust = repositoryPackage.trust
    }
    /// Confirms the downloaded artifact's own DEBIAN/control identity matches the authenticated index.
    /// File SHA256 and byte count are independently checked during E1 intake.
    public func matches(_ evidence: DEBInspectionEvidence) -> Bool {
        guard let sourceSHA = evidence.provenance.sourceSHA256,
              sourceSHA.caseInsensitiveCompare(sha256) == .orderedSame,
              evidence.provenance.sourceByteCount == UInt64(max(0, size)),
              evidence.packageIdentifier?.caseInsensitiveCompare(packageIdentifier) == .orderedSame,
              evidence.version == version,
              evidence.architecture?.caseInsensitiveCompare(architecture) == .orderedSame else { return false }
        return true
    }
    /// Managed fallback may accept a payload-only incomplete DEB only when the authenticated
    /// repository index binds the exact archive hash and size. If Control metadata exists, it
    /// must still agree with the repository identity; absent Control fields are never invented.
    public func matchesManagedFallback(_ evidence: DEBInspectionEvidence) -> Bool {
        guard let sourceSHA = evidence.provenance.sourceSHA256,
              sourceSHA.caseInsensitiveCompare(sha256) == .orderedSame,
              evidence.provenance.sourceByteCount == UInt64(max(0, size)) else { return false }
        if evidence.packageIdentifier != nil || evidence.version != nil || evidence.architecture != nil {
            return matches(evidence)
        }
        return evidence.integrity == .incompleteUsable && !evidence.hasControlArchive && evidence.hasPayloadArchive
    }
}

public struct E1InputBatchManifest: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let batchIdentifier: String
    public let installJobIdentifier: String
    public let suggestedTargetBundleIdentifier: String?
    public let files: [E1StagedInputFile]
    public let repositorySourceProvenance: E1RepositorySourceProvenance?
    public let acceptedAt: Date
    /// Digest of canonical, sorted manifest evidence; this is an integrity binding, not a signature.
    public let evidenceDigest: String?
    public init(batchIdentifier: String, installJobIdentifier: String, suggestedTargetBundleIdentifier: String?,
                files: [E1StagedInputFile], repositorySourceProvenance: E1RepositorySourceProvenance? = nil,
                acceptedAt: Date = .now) {
        self.schemaVersion = 3; self.batchIdentifier = batchIdentifier; self.installJobIdentifier = installJobIdentifier
        self.suggestedTargetBundleIdentifier = suggestedTargetBundleIdentifier; self.files = files
        self.repositorySourceProvenance = repositorySourceProvenance; self.acceptedAt = acceptedAt
        self.evidenceDigest = Self.calculateEvidenceDigest(batchIdentifier: batchIdentifier,
            installJobIdentifier: installJobIdentifier, target: suggestedTargetBundleIdentifier,
            files: files, repository: repositorySourceProvenance, acceptedAt: acceptedAt)
    }
    public func hasValidEvidenceDigest() -> Bool {
        guard let evidenceDigest else { return false }
        return evidenceDigest == Self.calculateEvidenceDigest(batchIdentifier: batchIdentifier,
            installJobIdentifier: installJobIdentifier, target: suggestedTargetBundleIdentifier,
            files: files, repository: repositorySourceProvenance, acceptedAt: acceptedAt)
    }
    private static func calculateEvidenceDigest(batchIdentifier: String, installJobIdentifier: String,
        target: String?, files: [E1StagedInputFile], repository: E1RepositorySourceProvenance?, acceptedAt: Date) -> String {
        func token(_ value: String?) -> String {
            guard let value else { return "N" }
            return "S" + Data(value.utf8).base64EncodedString()
        }
        let acceptedNanoseconds = Int64(acceptedAt.timeIntervalSince1970 * 1_000_000_000)
        var lines = ["E1-MANIFEST-3", token(batchIdentifier), token(installJobIdentifier), token(target),
                     String(acceptedNanoseconds)]
        for file in files.sorted(by: { $0.relativePath < $1.relativePath }) {
            lines.append(["F", token(file.originalName), token(file.relativePath), file.kind.rawValue,
                          String(file.byteCount), file.sha256.lowercased(), String(file.entryCount ?? 1),
                          token(file.directoryEvidenceSHA256)].joined(separator: "\t"))
        }
        if let repository {
            lines.append(["R", token(repository.repositoryIdentifier), token(repository.repositoryName),
                token(repository.component), token(repository.packageIdentifier), token(repository.version),
                token(repository.architecture), token(repository.filename), String(repository.size),
                repository.sha256.lowercased(), token(repository.downloadURL), repository.trust.rawValue].joined(separator: "\t"))
        } else { lines.append("R\t<none>") }
        return SHA256Digest.hex(Data(lines.joined(separator: "\n").utf8))
    }
}
public struct E1InputIntakeResult: Sendable {
    public let job: InstallJob
    public let manifest: E1InputBatchManifest
    public let stagedDirectory: URL
}
public enum E1InputIntakeError: Error, LocalizedError {
    case emptySelection, inaccessible(String), unsupported(String), invalid(String), sizeLimit, hashMismatch, unsafeDirectory(String), tooManyEntries, directoryEnumerationFailed(String)
    public var errorDescription: String? {
        switch self {
        case .emptySelection: return "请至少选择一个输入文件。"
        case .inaccessible(let name): return "无法取得所选文件的安全访问权限：\(name)"
        case .unsupported(let reason): return reason
        case .invalid(let name): return "输入文件无效或不是普通文件：\(name)"
        case .sizeLimit: return "输入超过单文件 2 GiB 或本批次 4 GiB 的限制。"
        case .hashMismatch: return "暂存文件与原始输入的 SHA-256 不一致，已取消本次导入。"
        case .unsafeDirectory(let path): return "目录包含符号链接或特殊文件，拒绝递归导入：\(path)"
        case .tooManyEntries: return "目录/批次文件数量超过安全上限 20,000。"
        case .directoryEnumerationFailed(let detail): return "目录枚举未完整完成，拒绝接受部分输入：\(detail)"
        }
    }
}
