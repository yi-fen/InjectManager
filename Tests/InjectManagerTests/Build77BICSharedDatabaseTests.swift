import XCTest
import CSQLite
@testable import InjectManager

final class Build77BICSharedDatabaseTests: XCTestCase {
    func testBICEvidencePersistsAcrossRepositoryInstancesAndReusesCapabilitySuperset() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build77-bic-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("BICSharedTechnical.sqlite")
        let digest = String(repeating: "a", count: 64)
        let now = Date()
        let capabilities: Set<BinaryAnalysisCapability> = [.machOHeader, .loadCommands, .objectiveCSections, .objectiveCMetadata]
        let first = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: url)
        let record = BinaryIntelligenceEvidenceRecord(domain: .machO, contentSHA256: digest,
            analyzerVersion: "test-analyzer/1", schemaVersion: 2, capabilities: capabilities,
            analyzedAt: now, expiresAt: now.addingTimeInterval(3600), payload: Data("canonical-report".utf8))
        try await first.save(record)

        let reopened = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: url)
        let hit = try await reopened.find(domain: .machO, contentSHA256: digest,
            analyzerVersion: "test-analyzer/1", schemaVersion: 2,
            requiredCapabilities: [.machOHeader, .objectiveCSections], now: now)
        XCTAssertEqual(hit?.payload, record.payload)
        XCTAssertEqual(hit?.capabilities, capabilities)
        let count = try await reopened.recordCount()
        XCTAssertEqual(count, 1)
    }

    func testBICIdentityValidatedLookupIgnoresTTLAndRejectsAnalyzerOrSchemaMismatch() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build77-expiry-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let now = Date()
        let record = BinaryIntelligenceEvidenceRecord(domain: .dyldSharedCache,
            contentSHA256: String(repeating: "b", count: 64), analyzerVersion: "dyld/1", schemaVersion: 1,
            capabilities: [.dyldSharedCache], analyzedAt: now.addingTimeInterval(-7200),
            expiresAt: now.addingTimeInterval(-3600), payload: Data([1, 2, 3]))
        try await repository.save(record)
        let expired = try await repository.find(domain: .dyldSharedCache, contentSHA256: record.contentSHA256,
            analyzerVersion: "dyld/1", schemaVersion: 1, requiredCapabilities: [.dyldSharedCache], now: now)
        XCTAssertEqual(expired?.payload, record.payload,
            "Identity-validated evidence is governed by explicit invalidation and identity checks, not the old TTL field")
        let wrongVersion = try await repository.find(domain: .dyldSharedCache, contentSHA256: record.contentSHA256,
            analyzerVersion: "dyld/2", schemaVersion: 1, requiredCapabilities: [.dyldSharedCache], now: now)
        XCTAssertNil(wrongVersion)
    }

    func testBuild77DatabaseMigratesLegacyTTLRowsWithoutPromotingThemToIdentityValidated() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build78-r1-migration-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("bic.sqlite")
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(url.path, &db), SQLITE_OK)
        let now = Date()
        let digest = String(repeating: "c", count: 64)
        let expires = now.addingTimeInterval(3600).timeIntervalSince1970
        let analyzed = now.timeIntervalSince1970
        let sql = """
        CREATE TABLE bic_schema_migrations(version INTEGER PRIMARY KEY NOT NULL, applied_at REAL NOT NULL);
        INSERT INTO bic_schema_migrations(version,applied_at) VALUES(1,0);
        CREATE TABLE bic_evidence_records (
            record_id TEXT PRIMARY KEY NOT NULL, domain TEXT NOT NULL, content_sha256 TEXT NOT NULL,
            analyzer_version TEXT NOT NULL, schema_version INTEGER NOT NULL, capabilities_json BLOB NOT NULL,
            analyzed_at REAL NOT NULL, expires_at REAL NOT NULL, payload BLOB NOT NULL,
            UNIQUE(domain, content_sha256, analyzer_version, schema_version, capabilities_json));
        INSERT INTO bic_evidence_records(record_id,domain,content_sha256,analyzer_version,schema_version,capabilities_json,analyzed_at,expires_at,payload)
        VALUES('legacy-row','machO','\(digest)','build77/1',2,'["machOHeader"]',\(analyzed),\(expires),x'0102');
        """
        XCTAssertEqual(sqlite3_exec(db, sql, nil, nil, nil), SQLITE_OK)
        sqlite3_close(db)

        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: url)
        let migrated = try await repository.find(domain: .machO, contentSHA256: digest,
            analyzerVersion: "build77/1", schemaVersion: 2, requiredCapabilities: [.machOHeader], now: now)
        XCTAssertNil(migrated, "Build77 TTL rows are quarantined and never enter the current identity-validated read path")
        let allCoverage = try await repository.findAllCoverage(domain: .machO, contentSHA256: digest,
            analyzerVersion: "build77/1", schemaVersion: 2, now: now)
        XCTAssertTrue(allCoverage.isEmpty, "No shared BIC reader may reuse quarantined TTL evidence")
        let retainedLegacyCount = try await repository.recordCount()
        XCTAssertEqual(retainedLegacyCount, 1, "The old row remains available only for expiry cleanup; it is not promoted")
        let purged = try await repository.purgeQuarantinedLegacyTTL(before: Date(timeIntervalSince1970: expires + 1))
        XCTAssertEqual(purged, 1)
        let remainingLegacyCount = try await repository.recordCount()
        XCTAssertEqual(remainingLegacyCount, 0)
        do {
            try await repository.save(BinaryIntelligenceEvidenceRecord(domain: .machO,
                contentSHA256: digest, analyzerVersion: "build77/1", schemaVersion: 2,
                capabilities: [.machOHeader], analyzedAt: now, expiresAt: now.addingTimeInterval(3600),
                payload: Data([1, 2]), freshnessMode: .legacyTTL))
            XCTFail("New legacyTTL records must never be written")
        } catch let error as SQLiteBinaryIntelligenceEvidenceRepositoryError {
            guard case .legacyEvidenceWriteRejected = error else { return XCTFail("Unexpected error: \(error)") }
        }
    }

    func testCoordinatorUsesPersistentLookupBeforeInvokingCoreAndRebindsRequestIdentity() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build77-readthrough-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let spy = Build77CountingCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: spy, evidenceRepository: repository,
                                                                 analyzerVersion: "build77-counting-core/1")
        let bytes = Data([0xCA, 0xFE, 0xBA, 0xBE])
        let firstRequest = BinaryAnalysisRequest(inputID: "first", relativePath: "A/First.dylib", data: bytes,
                                                 requestedCapabilities: [.machOHeader])
        let secondRequest = BinaryAnalysisRequest(inputID: "second", relativePath: "B/Second.dylib", data: bytes,
                                                  requestedCapabilities: [.machOHeader])
        let first = try await coordinator.execute(firstRequest, for: .e1InputProcessing).report
        let second = try await coordinator.execute(secondRequest, for: .e3PluginAnalysis).report
        XCTAssertEqual(first.inputID, "first")
        XCTAssertEqual(second.inputID, "second")
        XCTAssertEqual(second.relativePath, "B/Second.dylib")
        let calls = await spy.callCount()
        XCTAssertEqual(calls, 1)
    }

    func testBICDatabaseIsSeparateFromInventoryDatabasePath() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build77-separation-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let inventoryURL = root.appendingPathComponent("InjectManager.sqlite3")
        let bicURL = inventoryURL.deletingLastPathComponent().appendingPathComponent("BICSharedTechnical.sqlite")
        _ = try SQLiteInventoryRepository(databaseURL: inventoryURL)
        _ = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: bicURL)
        XCTAssertNotEqual(inventoryURL.standardizedFileURL, bicURL.standardizedFileURL)
        XCTAssertTrue(FileManager.default.fileExists(atPath: inventoryURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: bicURL.path))
    }
}

private actor Build77CountingCore: BinaryIntelligencePort {
    private var calls = 0
    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        calls += 1
        return BinaryEvidenceReport(schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            inputID: request.inputID, relativePath: request.relativePath, byteCount: UInt64(request.data.count),
            contentSHA256: nil, origin: .fileBytes, confidence: .observed, sliceCount: 0,
            architectures: [], isUniversal: false, slices: [], diagnostics: [],
            analyzerVersion: "build77-counting-core/1", availableCapabilities: [],
            unavailableCapabilities: request.requestedCapabilities)
    }
    func callCount() -> Int { calls }
}
