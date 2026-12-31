import Foundation

public struct RepositoryRecord: Codable, Equatable, Sendable, Identifiable {
    public let id: UUID
    public var name: String
    public var baseURL: String
    /// Empty means a flat repository root; otherwise this is the APT suite/codename.
    public var distribution: String
    /// APT components for suite-based repositories, e.g. ["main", "tweaks"].
    public var components: [String]
    public var isEnabled: Bool
    public var trustedKeyringPath: String?
    /// Full OpenPGP primary-key fingerprint pinned to this repository.
    public var trustedKeyFingerprint: String?
    public var lastRefresh: Date?
    public var refreshState: String
    public var lastError: String?
    public var keyringSHA256: String?
    public var verifiedReleaseSHA256: String?
    public var verifiedIndexPath: String?
    /// Authenticated Release fields retained for repository provenance and diagnostics.
    public var verifiedReleaseFields: [String: String]?
    public var verifiedSignerFingerprint: String?
    public init(id: UUID = UUID(), name: String, baseURL: String, distribution: String = "", components: [String] = ["main"], isEnabled: Bool = true,
                trustedKeyringPath: String? = nil, trustedKeyFingerprint: String? = nil, lastRefresh: Date? = nil,
                refreshState: String = "never", lastError: String? = nil, keyringSHA256: String? = nil, verifiedReleaseSHA256: String? = nil, verifiedIndexPath: String? = nil, verifiedReleaseFields: [String: String]? = nil, verifiedSignerFingerprint: String? = nil) {
        self.id = id; self.name = name; self.baseURL = baseURL; self.distribution = distribution.trimmingCharacters(in: .whitespacesAndNewlines); self.components = components; self.isEnabled = isEnabled
        self.trustedKeyringPath = trustedKeyringPath; self.trustedKeyFingerprint = trustedKeyFingerprint; self.lastRefresh = lastRefresh
        self.refreshState = refreshState; self.lastError = lastError
        self.keyringSHA256 = keyringSHA256; self.verifiedReleaseSHA256 = verifiedReleaseSHA256; self.verifiedIndexPath = verifiedIndexPath; self.verifiedReleaseFields = verifiedReleaseFields; self.verifiedSignerFingerprint = verifiedSignerFingerprint
    }
}


public protocol RepositoryCatalogRepository: Sendable {
    func repositories() async throws -> [RepositoryRecord]
    func upsert(_ repository: RepositoryRecord) async throws
    func remove(identifier: UUID) async throws
    func replacePackages(repositoryID: UUID, records: [RepositoryPackageRecord]) async throws
    func packages(repositoryID: UUID) async throws -> [RepositoryPackageRecord]
    func beginRefresh(repositoryID: UUID) async throws -> Int64
    func commitVerifiedRefresh(repository: RepositoryRecord, records: [RepositoryPackageRecord], expectedGeneration: Int64) async throws
    func markRefreshFailed(repositoryID: UUID, expectedGeneration: Int64, message: String) async throws
    func invalidateTrust(repository: RepositoryRecord) async throws
}
