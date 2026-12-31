import Foundation

public struct E4ApplicationTargetRecord: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let bundleIdentifier: String
    public let displayName: String
    public let bundlePath: String
    public let executablePath: String?
    public let isSystemApplication: Bool
    public let binaryEvidenceReferences: [BinaryEvidenceReference]
    public let sourceInventoryRecordID: String
    public let inventoryScanID: String
    public let relatedPluginIdentifiers: [String]
    public let diagnostics: [String]
    public let analyzedAt: Date
}

public protocol E4ApplicationAnalysisRepository: Sendable {
    func save(_ record: E4ApplicationTargetRecord, revision: UInt64) async throws
    func find(bundleIdentifier: String) async throws -> E4ApplicationTargetRecord?
    func all() async throws -> [E4ApplicationTargetRecord]
}
