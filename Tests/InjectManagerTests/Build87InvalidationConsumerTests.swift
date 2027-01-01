import XCTest
@testable import InjectManager

final class Build87InvalidationConsumerTests: XCTestCase {
    private func db(_ name: String) -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("Build87-\(UUID().uuidString)-\(name).sqlite")
    }

    func testDurableInvalidationsMarkE3E4AndE5StaleBeforeAcknowledgement() async throws {
        let sharedURL = db("shared")
        let shared = try SQLiteSharedBusinessDataStore(databaseURL: sharedURL)
        let e3 = try SQLiteE3PluginAnalysisRepository(databaseURL: db("e3"))
        let e4 = try SQLiteE4ApplicationAnalysisRepository(databaseURL: db("e4"))
        let e5 = try SQLiteGeneratedPlistRegistryRepository(databaseURL: db("e5"))

        let e3Record = E3PluginAnalysisRecord(id: "plugin.one", pluginIdentifier: "plugin.one", displayName: "One",
            packageGroupIdentifier: "group.one", componentIdentifiers: ["component.one"], sourceInventoryRecordID: "inventory.plugin:one:r1",
            inventoryScanID: "scan-1", binaryEvidenceReferences: [], diagnostics: [], analysisVersion: "test/1", analyzedAt: .now,
            admissionAssessment: .init(status: .insufficientBinaryEvidence, reasons: ["test"]))
        try await e3.save(e3Record, revision: 1)
        let e4Record = E4ApplicationTargetRecord(id: "com.example.app", bundleIdentifier: "com.example.app", displayName: "App",
            bundlePath: "/Applications/App.app", executablePath: nil, isSystemApplication: false, binaryEvidenceReferences: [],
            sourceInventoryRecordID: "inventory.application:app:r1", inventoryScanID: "scan-1", relatedPluginIdentifiers: [], diagnostics: [], analyzedAt: .now)
        try await e4.save(e4Record, revision: 1)
        try await e5.insert(.init(componentRelativePath: "a.dylib", componentSHA256: String(repeating: "a", count: 64),
            plistRelativePath: "Filter.plist", plistSHA256: String(repeating: "b", count: 64), targetBundleIdentifier: "com.example.app",
            generatorVersion: "test/1", analysisEvidenceIdentifier: "analysis-1"))

        let inventory = SharedBusinessDataRecord(id: "inventory.plugin:one:r2", kind: .inventoryPlugin, entityID: "plugin.one",
            schemaVersion: 1, revision: 2, createdAt: .now, updatedAt: .now,
            provenance: .init(producer: .e8Inventory, producerComponent: "test"), payload: Data("{\"v\":2}".utf8))
        try await BusinessDataDomainPublisher(owner: .e8Inventory, store: shared).publish(inventory)

        let handlers: [BusinessDataDomain: @Sendable (BusinessDataRecoveryContext) async throws -> BusinessDataRecoveryOutcome] =
            Dictionary(uniqueKeysWithValues: BusinessDataDomain.allCases.map { domain in
                let handler: @Sendable (BusinessDataRecoveryContext) async throws -> BusinessDataRecoveryOutcome = { _ in
                    switch domain {
                    case .e3PluginAnalysis, .e4ApplicationAnalysis, .e5CompatibilityConfiguration: return .blocked
                    default: return .completed
                    }
                }
                return (domain, handler)
            })
        let executor = BusinessDataRecoveryRegistry(handlers: handlers)
        let coordinator = BusinessDataInvalidationCoordinator(lifecycle: shared, e3: e3, e4: e4, e5: e5,
            versionVerifier: BusinessDataDependencyVersionVerifier(reader: shared), recoveryExecutor: executor)
        let applied = try await coordinator.processPending()
        // Marking a result stale is not a completed re-analysis. These three events remain pending.
        XCTAssertEqual(applied, 0)
        let staleE3 = try await e3.staleEntityIDs()
        let staleE4 = try await e4.staleEntityIDs()
        let staleE5 = try await e5.staleRecordIdentifiers()
        let e5Snapshot = try await e5.snapshot()
        let pendingE3 = try await shared.pendingInvalidations(for: .e3PluginAnalysis)
        let pendingE4 = try await shared.pendingInvalidations(for: .e4ApplicationAnalysis)
        let pendingE5 = try await shared.pendingInvalidations(for: .e5CompatibilityConfiguration)
        XCTAssertEqual(staleE3, ["plugin.one"])
        XCTAssertEqual(staleE4, ["com.example.app"])
        XCTAssertEqual(staleE5.count, 1)
        XCTAssertEqual(e5Snapshot.records.first?.isStale, true)
        XCTAssertEqual(pendingE3.count, 1); XCTAssertEqual(pendingE4.count, 1); XCTAssertEqual(pendingE5.count, 1)
    }

    func testSuccessfulFreshAnalysisSaveClearsItsStaleMarker() async throws {
        let repository = try SQLiteE3PluginAnalysisRepository(databaseURL: db("e3"))
        let record = E3PluginAnalysisRecord(id: "plugin.one", pluginIdentifier: "plugin.one", displayName: "One",
            packageGroupIdentifier: "group.one", componentIdentifiers: [], sourceInventoryRecordID: "inventory.plugin:one:r1",
            inventoryScanID: "scan-1", binaryEvidenceReferences: [], diagnostics: [], analysisVersion: "test/1", analyzedAt: .now,
            admissionAssessment: .init(status: .insufficientBinaryEvidence, reasons: ["test"]))
        try await repository.save(record, revision: 1)
        try await repository.markAllStale(reason: "inventory changed", sourceEventID: "event-1")
        let staleBefore = try await repository.staleEntityIDs()
        XCTAssertEqual(staleBefore, ["plugin.one"])
        try await repository.save(record, revision: 2)
        let staleAfter = try await repository.staleEntityIDs()
        XCTAssertTrue(staleAfter.isEmpty)
    }
}
