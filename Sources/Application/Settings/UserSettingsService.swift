import Foundation

public actor UserSettingsService {
    private let repository: any UserSettingsRepository
    private let sharedPublisher: BusinessDataRepositoryPublisherAdapter?
    private var lastPublishedRevision: UInt64 = 0
    public init(repository: any UserSettingsRepository,
                sharedPublisher: BusinessDataRepositoryPublisherAdapter? = nil) {
        self.repository = repository; self.sharedPublisher = sharedPublisher
    }
    public func load() async throws -> UserSettings {
        let value = try await repository.load()
        try await publish(value)
        return value
    }
    public func update(_ settings: UserSettings) async throws {
        guard settings.schemaVersion == 1 else { throw UserSettingsError.unsupportedSchema(settings.schemaVersion) }
        try await repository.save(settings)
        try await publish(settings)
    }

    /// Rebuilds E8's read-only projection from the authoritative settings file at startup.
    public func republishCurrentSettings() async throws {
        let value = try await repository.load()
        try await publish(value)
    }

    private func publish(_ settings: UserSettings) async throws {
        guard let sharedPublisher else { return }
        let wallClock = UInt64(max(1, Date().timeIntervalSince1970 * 1_000_000))
        let revision = max(wallClock, lastPublishedRevision &+ 1)
        lastPublishedRevision = revision
        try await sharedPublisher.publish(kind: .inventoryPrivateSettings,
            entityID: "user-settings", revision: revision, value: settings,
            sourceRecordIDs: ["user-settings.plist"], correlationID: "e8-settings-\(revision)")
    }
}

public enum UserSettingsError: Error, LocalizedError {
    case unsupportedSchema(Int)
    public var errorDescription: String? {
        switch self { case .unsupportedSchema(let version): return "不支持的设置数据版本：\(version)" }
    }
}
