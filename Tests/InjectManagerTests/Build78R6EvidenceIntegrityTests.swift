import XCTest
import CSQLite
@testable import InjectManager

final class Build78R6EvidenceIntegrityTests: XCTestCase {
    func testInvalidationFenceRejectsAnalysisThatStartedBeforeInvalidation() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-r6-fence-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("bic.sqlite")
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: url)
        let digest = String(repeating: "a", count: 64)
        let started = Date(timeIntervalSince1970: 1_700_000_000)
        let invalidated = Date(timeIntervalSince1970: 1_700_000_100)
        try await repository.invalidate(domain: .machO, contentSHA256: digest, reason: "security revalidation", at: invalidated)
        let record = BinaryIntelligenceEvidenceRecord(domain: .machO, contentSHA256: digest,
            analyzerVersion: "r6-test", schemaVersion: 1, capabilities: [.machOHeader],
            analyzedAt: started, expiresAt: .distantFuture, payload: Data([1, 2, 3]),
            freshnessMode: .identityValidated)
        do {
            try await repository.save(record)
            XCTFail("stale in-flight analysis must not resurrect invalidated evidence")
        } catch SQLiteBinaryIntelligenceEvidenceRepositoryError.staleAnalysisRejected {
            // Expected: the write transaction checked the persistent invalidation fence.
        }
        let records = try await repository.findAllCoverage(domain: .machO, contentSHA256: digest,
            analyzerVersion: "r6-test", schemaVersion: 1, now: .now)
        XCTAssertTrue(records.isEmpty)
    }

    func testDomainWideInvalidationFenceAlsoRejectsInFlightWrites() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-r6-domain-fence-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let started = Date(timeIntervalSince1970: 1_700_000_000)
        let invalidated = Date(timeIntervalSince1970: 1_700_000_200)
        try await repository.invalidate(domain: .machO, contentSHA256: nil, reason: "domain-wide analyzer reset", at: invalidated)
        let record = BinaryIntelligenceEvidenceRecord(domain: .machO,
            contentSHA256: String(repeating: "d", count: 64), analyzerVersion: "r6-test", schemaVersion: 1,
            capabilities: [.machOHeader], analyzedAt: started, expiresAt: .distantFuture,
            payload: Data([4, 5, 6]), freshnessMode: .identityValidated)
        do {
            try await repository.save(record)
            XCTFail("domain-wide invalidation must fence analyses already in flight")
        } catch SQLiteBinaryIntelligenceEvidenceRepositoryError.staleAnalysisRejected {
            // Expected.
        }
    }

    func testPayloadChecksumRejectsTamperedEvidence() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-r6-payload-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("bic.sqlite")
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: url)
        let digest = String(repeating: "b", count: 64)
        try await repository.save(BinaryIntelligenceEvidenceRecord(domain: .machO, contentSHA256: digest,
            analyzerVersion: "r6-test", schemaVersion: 1, capabilities: [.machOHeader], analyzedAt: .now,
            expiresAt: .distantFuture, payload: Data([1, 2, 3]), freshnessMode: .identityValidated))

        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(url.path, &db), SQLITE_OK)
        defer { if let db { sqlite3_close(db) } }
        XCTAssertEqual(sqlite3_exec(db, "UPDATE bic_evidence_records SET payload=x'01020304';", nil, nil, nil), SQLITE_OK)
        do {
            _ = try await repository.find(domain: .machO, contentSHA256: digest, analyzerVersion: "r6-test",
                schemaVersion: 1, requiredCapabilities: [.machOHeader], now: .now)
            XCTFail("tampered payload must be rejected")
        } catch SQLiteBinaryIntelligenceEvidenceRepositoryError.integrityMismatch {
            // Expected fail-closed behavior.
        }
    }

    func testIndependentSQLiteConnectionsSerializeConcurrentCapabilityWrites() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-r6-writers-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("bic.sqlite")
        let capabilities: [BinaryAnalysisCapability] = [.machOHeader, .loadCommands, .sections,
            .dependencies, .symbolTable, .exports, .binds, .chainedFixups]
        let repositories = try capabilities.map { _ in try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: url) }
        let digest = String(repeating: "c", count: 64)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for (index, capability) in capabilities.enumerated() {
                let repository = repositories[index]
                group.addTask {
                    try await repository.save(BinaryIntelligenceEvidenceRecord(domain: .machO,
                        contentSHA256: digest, analyzerVersion: "r6-writer", schemaVersion: 1,
                        capabilities: [capability], analyzedAt: Date(timeIntervalSince1970: 1_800_000_000 + Double(index)),
                        expiresAt: .distantFuture, payload: Data([UInt8(index), 0xAA]),
                        freshnessMode: .identityValidated, evidenceSource: "writer-\(index)"))
                }
            }
            try await group.waitForAll()
        }
        let records = try await repositories[0].findAllCoverage(domain: .machO, contentSHA256: digest,
            analyzerVersion: "r6-writer", schemaVersion: 1, now: .now)
        XCTAssertEqual(records.count, capabilities.count)
        XCTAssertEqual(Set(records.flatMap(\.capabilities)), Set(capabilities))
        let integrity = try await repositories[0].integrityCheck()
        XCTAssertEqual(integrity, "ok")
    }

    func testOverlappingConcurrentRequestsSerializeByContentAndAnalyzeOnlyMissingCoverage() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-r6-overlap-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let core = Build78R6DelayedCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository,
            analyzerVersion: "build78-recording-core/1")
        let bytes = Data([0xCA, 0xFE, 0xBA, 0xBE, 0x01])
        let narrow = BinaryAnalysisRequest(inputID: "narrow", relativePath: "A", data: bytes,
            requestedCapabilities: [.machOHeader])
        let wide = BinaryAnalysisRequest(inputID: "wide", relativePath: "B", data: bytes,
            requestedCapabilities: [.machOHeader, .sections])
        async let first = coordinator.execute(narrow, for: .applicationInventoryScanner)
        async let second = coordinator.execute(wide, for: .e1InputProcessing)
        let results = try await (first, second)
        XCTAssertTrue(results.0.report.availableCapabilities.contains(.machOHeader))
        XCTAssertTrue(results.1.report.availableCapabilities.isSuperset(of: [.machOHeader, .sections]))
        let calls = await core.requestedCapabilitySets()
        XCTAssertLessThanOrEqual(calls.count, 2)
        if calls.count == 2 {
            XCTAssertTrue(calls[0].isDisjoint(with: calls[1]), "serialized overlapping requests must analyze only uncovered capabilities")
        }
    }
}

private actor Build78R6DelayedCore: BinaryIntelligencePort {
    private var requests: [Set<BinaryAnalysisCapability>] = []
    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        requests.append(request.requestedCapabilities)
        try await Task.sleep(nanoseconds: 80_000_000)
        return BinaryEvidenceReport(schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            inputID: request.inputID, relativePath: request.relativePath, byteCount: UInt64(request.data.count),
            contentSHA256: SHA256Hasher.hash(request.data), origin: .fileBytes, confidence: .observed,
            sliceCount: 0, architectures: [], isUniversal: false, slices: [], diagnostics: [],
            analyzerVersion: "build78-recording-core/1", availableCapabilities: request.requestedCapabilities,
            unavailableCapabilities: [])
    }
    func requestedCapabilitySets() -> [Set<BinaryAnalysisCapability>] { requests }
}
