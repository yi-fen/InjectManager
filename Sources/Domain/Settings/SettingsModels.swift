import Foundation

public enum AppLanguagePreference: String, Codable, CaseIterable, Sendable {
    case system, simplifiedChinese, english
    public var displayName: String {
        switch self { case .system: return "跟随系统"; case .simplifiedChinese: return "简体中文"; case .english: return "English" }
    }
}

/// User-controlled policy only. It does not classify inputs or execute installation routes.
public struct DEBInstallationPolicySettings: Codable, Equatable, Sendable {
    public var completeSoftwareConversionFailureToRootHidePatcher: Bool
    public var completePluginConversionFailureToManaged: Bool
    public var unknownDEBToDPKG: Bool
    public var incompletePluginDEBToManaged: Bool
    public var incompleteSoftwareDEBToDPKG: Bool

    public init(completeSoftwareConversionFailureToRootHidePatcher: Bool = true,
                completePluginConversionFailureToManaged: Bool = true,
                unknownDEBToDPKG: Bool = true,
                incompletePluginDEBToManaged: Bool = true,
                incompleteSoftwareDEBToDPKG: Bool = true) {
        self.completeSoftwareConversionFailureToRootHidePatcher = completeSoftwareConversionFailureToRootHidePatcher
        self.completePluginConversionFailureToManaged = completePluginConversionFailureToManaged
        self.unknownDEBToDPKG = unknownDEBToDPKG
        self.incompletePluginDEBToManaged = incompletePluginDEBToManaged
        self.incompleteSoftwareDEBToDPKG = incompleteSoftwareDEBToDPKG
    }
}

public struct ApplicationDisplaySettings: Codable, Equatable, Sendable {
    public var showSystemApplications: Bool
    public init(showSystemApplications: Bool = true) { self.showSystemApplications = showSystemApplications }
}

public struct UserSettings: Codable, Equatable, Sendable {
    public var schemaVersion: Int
    public var language: AppLanguagePreference
    public var applicationDisplay: ApplicationDisplaySettings
    public var debInstallation: DEBInstallationPolicySettings
    public init(schemaVersion: Int = 1, language: AppLanguagePreference = .system,
                applicationDisplay: ApplicationDisplaySettings = .init(),
                debInstallation: DEBInstallationPolicySettings = .init()) {
        self.schemaVersion = schemaVersion; self.language = language
        self.applicationDisplay = applicationDisplay; self.debInstallation = debInstallation
    }
    public static let defaults = UserSettings()
}

public protocol UserSettingsRepository: Sendable {
    func load() async throws -> UserSettings
    func save(_ settings: UserSettings) async throws
}
