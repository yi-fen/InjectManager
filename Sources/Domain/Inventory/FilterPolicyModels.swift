import Foundation

public struct FilterPolicyBaseline: Codable, Equatable, Sendable {
    public let canonicalPath: String
    public let originalFilterSHA256: String
    public let originalBundles: [String]
    public let createdAt: Date

    public init(canonicalPath: String, originalFilterSHA256: String,
                originalBundles: [String], createdAt: Date = .now) {
        self.canonicalPath = URL(fileURLWithPath: canonicalPath).standardizedFileURL.path
        self.originalFilterSHA256 = originalFilterSHA256.lowercased()
        self.originalBundles = originalBundles
        self.createdAt = createdAt
    }
}
