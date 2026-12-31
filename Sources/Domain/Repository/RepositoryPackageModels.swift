import Foundation

public enum RepositoryPackageTrust: String, Codable, Sendable { case authenticated, unauthenticated, unknown }

/// Remote APT metadata. This model is deliberately separate from PluginRecord:
/// an indexed package is not evidence that anything is installed locally.
public struct RepositoryPackageRecord: Identifiable, Codable, Hashable, Sendable {
    public var id: String { [repositoryID.uuidString, component, packageIdentifier, version, architecture].joined(separator: "|") }
    public let repositoryID: UUID
    public let repositoryName: String
    public let packageIdentifier: String
    public let name: String?
    public let version: String
    /// APT component from the verified index path (empty for flat repositories).
    public let component: String
    public let architecture: String
    public let section: String?
    public let maintainer: String?
    public let author: String?
    public let description: String?
    public let filename: String
    public let size: Int64
    public let sha256: String
    public let depends: String?
    public let homepage: String?
    public let icon: String?
    public let installedSize: Int64?
    public let sourceURL: URL
    public let trust: RepositoryPackageTrust

    public init(repositoryID: UUID, repositoryName: String, packageIdentifier: String, name: String?, version: String,
                architecture: String, component: String = "", section: String?, maintainer: String?, author: String?, description: String?,
                filename: String, size: Int64, sha256: String, depends: String?, homepage: String?, icon: String? = nil, installedSize: Int64? = nil, sourceURL: URL,
                trust: RepositoryPackageTrust = .unknown) {
        self.repositoryID = repositoryID; self.repositoryName = repositoryName; self.packageIdentifier = packageIdentifier
        self.name = name; self.version = version; self.architecture = architecture; self.component = component; self.section = section
        self.maintainer = maintainer; self.author = author; self.description = description; self.filename = filename
        self.size = size; self.sha256 = sha256.lowercased(); self.depends = depends; self.homepage = homepage; self.icon = icon; self.installedSize = installedSize; self.sourceURL = sourceURL; self.trust = trust
    }
}

public struct RepositoryCategory: Identifiable, Hashable, Sendable {
    public var id: String { section }
    public let section: String
    public let packageCount: Int
    public init(section: String, packageCount: Int) { self.section = section; self.packageCount = packageCount }
}

