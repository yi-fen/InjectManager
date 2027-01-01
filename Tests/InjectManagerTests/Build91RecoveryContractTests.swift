import XCTest
@testable import InjectManager

final class Build91RecoveryContractTests: XCTestCase {
    private func url() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("Build91-\(UUID().uuidString).sqlite")
    }

    func testTypedE3E4E5RecoveryPortsFailClosedWithoutTargetResolver() async throws {
        let event = SharedBusinessDataInvalidation(id: "b91-e3", sourceOwner: .e8Inventory,
            sourceKind: .inventoryPlugin, sourceEntityID: "plugin.a", sourceRevision: 1,
            consumer: .e3PluginAnalysis, reason: "source changed", createdAt: .now, isAcknowledged: false)
        let verification = BusinessDataDependencyVerification(event: event, observedRevision: 1, state: .current)
        let context = BusinessDataRecoveryContext(event: event, verification: verification, observedRecords: [])
        let registry = NineDomainRecoveryExecutionRegistry(remainingDomainExecutors: BusinessDataRecoveryRegistry(handlers: [:]))
        let outcome = try await registry.execute(context)
        XCTAssertEqual(outcome, .blocked)
    }

    func testDependencySetIsCapturedAndCompareBeforeCommitDetectsChange() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: url())
        let publisher = BusinessDataDomainPublisher(owner: .e8Inventory, store: store)
        func record(_ kind: SharedBusinessRecordKind, _ id: String, _ revision: UInt64) -> SharedBusinessDataRecord {
            SharedBusinessDataRecord(id: "\(kind.rawValue):\(id):r\(revision)", kind: kind, entityID: id,
                schemaVersion: 1, revision: revision, createdAt: .now, updatedAt: .now,
                provenance: .init(producer: .e8Inventory, producerComponent: "Build91Tests"),
                payload: Data("\(id)-\(revision)".utf8))
        }
        try await publisher.publish(record(.inventoryPlugin, "plugin.a", 1))
        try await publisher.publish(record(.inventorySnapshot, "current", 1))
        let verifier = BusinessDataDependencyVersionVerifier(reader: store)
        let references = [
            BusinessDataDependencyReference(owner: .e8Inventory, kind: .inventoryPlugin, entityID: "plugin.a"),
            BusinessDataDependencyReference(owner: .e8Inventory, kind: .inventorySnapshot, entityID: "current")
        ]
        let bindings = try await verifier.capture(references, requester: .e3PluginAnalysis)
        XCTAssertEqual(bindings.count, 2)
        let initiallyUnchanged = try await verifier.verifyUnchanged(bindings, requester: .e3PluginAnalysis)
        XCTAssertTrue(initiallyUnchanged)
        try await publisher.publish(record(.inventoryPlugin, "plugin.a", 2))
        let unchangedAfterMutation = try await verifier.verifyUnchanged(bindings, requester: .e3PluginAnalysis)
        XCTAssertFalse(unchangedAfterMutation)
    }

    func testE3E4E5RecoveryOutcomesHaveOwnerLocalDurableStores() async throws {
        let e3 = try SQLiteE3PluginAnalysisRepository(databaseURL: url())
        let e4 = try SQLiteE4ApplicationAnalysisRepository(databaseURL: url())
        let e5 = try SQLiteGeneratedPlistRegistryRepository(databaseURL: url())
        try await e3.recordRecoveryOutcome(eventID: "e3-event", outcome: .blocked)
        try await e4.recordRecoveryOutcome(eventID: "e4-event", outcome: .superseded)
        try await e5.recordRecoveryOutcome(eventID: "e5-event", outcome: .failed)
        // Re-recording the same event is an idempotent update, not a duplicate row failure.
        try await e3.recordRecoveryOutcome(eventID: "e3-event", outcome: .completed)
        try await e4.recordRecoveryOutcome(eventID: "e4-event", outcome: .blocked)
        try await e5.recordRecoveryOutcome(eventID: "e5-event", outcome: .blocked)
    }

    func testE5RegistryMarksSingleArtifactStaleAndRevalidationClearsIt() async throws {
        let repository = try SQLiteGeneratedPlistRegistryRepository(databaseURL: url())
        let record = GeneratedPlistRegistryRecord(componentRelativePath: "Components/A.dylib",
            componentSHA256: String(repeating: "a", count: 64), plistRelativePath: "Filters/A.plist",
            plistSHA256: String(repeating: "b", count: 64), targetBundleIdentifier: "com.example.target",
            generatorVersion: "Build95", analysisEvidenceIdentifier: "evidence-a")
        try await repository.insert(record)
        try await repository.markStale(recordIdentifier: record.recordIdentifier,
            reason: "artifact missing or changed", sourceEventID: "e5-recovery-test")
        let staleSnapshot = try await repository.snapshot()
        XCTAssertTrue(try XCTUnwrap(staleSnapshot.records.first).isStale)
        try await repository.markValidated(recordIdentifier: record.recordIdentifier)
        let validatedSnapshot = try await repository.snapshot()
        XCTAssertFalse(try XCTUnwrap(validatedSnapshot.records.first).isStale)
    }

    func testDependencyReferenceRejectsOwnerKindMismatch() async throws {
        let store = try SQLiteSharedBusinessDataStore(databaseURL: url())
        let verifier = BusinessDataDependencyVersionVerifier(reader: store)
        let reference = BusinessDataDependencyReference(owner: .e3PluginAnalysis,
            kind: .inventoryPlugin, entityID: "plugin.a")
        do {
            _ = try await verifier.capture([reference], requester: .e3PluginAnalysis)
            XCTFail("owner/kind mismatch must be rejected")
        } catch let error as SharedBusinessDataError {
            XCTAssertEqual(error, .invalidContract)
        }
    }
}
