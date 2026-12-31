import Foundation

public struct E3PluginIdentityRecord: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let pluginIdentifier: String
    public let displayName: String
    public let packageGroupIdentifier: String
    public let componentIdentifiers: [String]
    public let sourceInventoryRecordID: String
}

public struct E3PluginAnalysisRecord: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let pluginIdentifier: String
    public let displayName: String
    public let packageGroupIdentifier: String
    public let componentIdentifiers: [String]
    public let sourceInventoryRecordID: String
    public let inventoryScanID: String
    public let binaryEvidenceReferences: [BinaryEvidenceReference]
    public let diagnostics: [String]
    public let analysisVersion: String
    public let analyzedAt: Date
    public let admissionAssessment: E3PluginAdmissionAssessment
}

public enum E3PluginAdmissionStatus: String, Codable, Sendable { case requiresCompatibilityEvaluation, insufficientBinaryEvidence }
public struct E3PluginAdmissionAssessment: Codable, Equatable, Sendable {
    public let status: E3PluginAdmissionStatus
    public let reasons: [String]
    /// This is an E3 analysis-stage assessment, never an installation or elevated-write authorization.
    public var isInstallAuthorization: Bool { false }
}

public protocol E3PluginAnalysisRepository: Sendable {
    func save(_ record: E3PluginAnalysisRecord, revision: UInt64) async throws
    func find(pluginIdentifier: String) async throws -> E3PluginAnalysisRecord?
    func all() async throws -> [E3PluginAnalysisRecord]
}
