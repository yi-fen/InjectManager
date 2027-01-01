import XCTest
@testable import InjectManager

final class UserSettingsPersistenceTests: XCTestCase {
    func testFirstLoadCreatesAllEnabledDEBDefaultsAndPersistsChanges() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("user-settings.plist")
        let firstRepository = PropertyListUserSettingsRepository(fileURL: url)
        let service = UserSettingsService(repository: firstRepository)
        let defaults = try await service.load()
        XCTAssertTrue(defaults.debInstallation.completeSoftwareConversionFailureToRootHidePatcher)
        XCTAssertTrue(defaults.debInstallation.completePluginConversionFailureToManaged)
        XCTAssertTrue(defaults.debInstallation.unknownDEBToDPKG)
        XCTAssertTrue(defaults.debInstallation.incompletePluginDEBToManaged)
        XCTAssertTrue(defaults.debInstallation.incompleteSoftwareDEBToDPKG)
        XCTAssertTrue(defaults.applicationDisplay.showSystemApplications)
        var changed = defaults
        changed.language = .english
        changed.applicationDisplay.showSystemApplications = false
        changed.debInstallation.unknownDEBToDPKG = false
        try await service.update(changed)
        let secondService = UserSettingsService(repository: PropertyListUserSettingsRepository(fileURL: url))
        let restored = try await secondService.load()
        XCTAssertEqual(restored, changed)
    }
    func testE8AuthoritativeUserSettingsArePublishedAndReadableByEveryDomain() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try SQLiteSharedBusinessDataStore(databaseURL: root.appendingPathComponent("shared.sqlite"))
        let adapter = BusinessDataRepositoryPublisherAdapter(owner: .e8Inventory,
            publisher: BusinessDataDomainPublisher(owner: .e8Inventory, store: store))
        let service = UserSettingsService(repository: PropertyListUserSettingsRepository(fileURL: root.appendingPathComponent("settings.plist")),
            sharedPublisher: adapter)
        var settings = try await service.load()
        settings.language = .english
        settings.applicationDisplay.showSystemApplications = false
        try await service.update(settings)
        try await service.republishCurrentSettings()
        for requester in BusinessDataDomain.allCases {
            let rows = try await store.read(SharedBusinessDataQuery(requester: requester,
                owner: .e8Inventory, kind: .inventoryPrivateSettings, entityID: "user-settings", limit: 10))
            XCTAssertFalse(rows.isEmpty)
            let latest = try XCTUnwrap(rows.max(by: { $0.revision < $1.revision }))
            XCTAssertEqual(try JSONDecoder.businessDataDecoder.decode(UserSettings.self, from: latest.payload), settings)
        }
    }

}
