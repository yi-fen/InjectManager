import Foundation

/// Atomic, versioned settings persistence. It is deliberately separate from inventory facts.
public actor PropertyListUserSettingsRepository: UserSettingsRepository {
    private let fileURL: URL
    public init(fileURL: URL) { self.fileURL = fileURL }
    public func load() async throws -> UserSettings {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            let initial = UserSettings.defaults
            try await save(initial)
            return initial
        }
        let data = try Data(contentsOf: fileURL)
        let decoded = try PropertyListDecoder().decode(UserSettings.self, from: data)
        guard decoded.schemaVersion == 1 else { throw UserSettingsError.unsupportedSchema(decoded.schemaVersion) }
        return decoded
    }
    public func save(_ settings: UserSettings) async throws {
        try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let encoder = PropertyListEncoder(); encoder.outputFormat = .binary
        try encoder.encode(settings).write(to: fileURL, options: .atomic)
    }
}
