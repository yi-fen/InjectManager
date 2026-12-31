import Foundation

public struct GeneratedPlistRegistryRecord: Codable, Equatable, Sendable, Identifiable {
    public var id: String { recordIdentifier }
    public let schemaVersion: Int
    public let recordIdentifier: String
    public let componentRelativePath: String
    public let componentSHA256: String
    public let plistRelativePath: String
    public let plistSHA256: String
    public let targetBundleIdentifier: String
    public let generatorVersion: String
    public let analysisEvidenceIdentifier: String
    public let manifestSchemaVersion: Int
    public let createdAt: Date
    public let isStale: Bool

    public init(schemaVersion: Int = 1, recordIdentifier: String = UUID().uuidString.lowercased(),
                componentRelativePath: String, componentSHA256: String, plistRelativePath: String,
                plistSHA256: String, targetBundleIdentifier: String, generatorVersion: String,
                analysisEvidenceIdentifier: String, manifestSchemaVersion: Int = 1, createdAt: Date = .now, isStale: Bool = false) {
        self.schemaVersion = schemaVersion; self.recordIdentifier = recordIdentifier
        self.componentRelativePath = componentRelativePath; self.componentSHA256 = componentSHA256.lowercased()
        self.plistRelativePath = plistRelativePath; self.plistSHA256 = plistSHA256.lowercased()
        self.targetBundleIdentifier = targetBundleIdentifier.lowercased(); self.generatorVersion = generatorVersion
        self.analysisEvidenceIdentifier = analysisEvidenceIdentifier; self.manifestSchemaVersion = manifestSchemaVersion
        self.createdAt = createdAt; self.isStale = isStale
    }
}

public struct GeneratedPlistRegistrySnapshot: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let records: [GeneratedPlistRegistryRecord]
    public init(schemaVersion: Int = 1, records: [GeneratedPlistRegistryRecord]) {
        self.schemaVersion = schemaVersion; self.records = records
    }
}

public enum GeneratedPlistRegistryError: Error, LocalizedError, Equatable {
    case corruptRegistry, conflictingRecord
    public var errorDescription: String? {
        switch self {
        case .corruptRegistry: return "生成 Plist 注册表损坏或版本不受支持。"
        case .conflictingRecord: return "相同组件与目标 APP 已存在不同生成记录，拒绝覆盖。"
        }
    }
}

public protocol GeneratedPlistFreshnessManaging: Sendable {
    func markAllStale(reason: String, sourceEventID: String) async throws
    func markStale(recordIdentifier: String, reason: String, sourceEventID: String) async throws
    func staleRecordIdentifiers() async throws -> [String]
    func markValidated(recordIdentifier: String) async throws
}

public protocol GeneratedPlistRegistryPersisting: Sendable {
    func snapshot() async throws -> GeneratedPlistRegistrySnapshot
    func insert(_ record: GeneratedPlistRegistryRecord) async throws
}
