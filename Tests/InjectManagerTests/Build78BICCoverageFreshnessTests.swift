import XCTest
@testable import InjectManager

final class Build78BICCoverageFreshnessTests: XCTestCase {
    func testPartialEvidenceIsIncrementallyExtendedWithoutReanalyzingCoveredCapabilities() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build78-incremental-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let core = Build78RecordingCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository,
            analyzerVersion: "build78-recording-core/1")
        let bytes = Data([0xCA, 0xFE, 0xBA, 0xBE, 1, 2, 3])

        let first = BinaryAnalysisRequest(inputID: "first", relativePath: "A", data: bytes,
                                          requestedCapabilities: [.machOHeader])
        _ = try await coordinator.execute(first, for: .e1InputProcessing)
        let expanded = BinaryAnalysisRequest(inputID: "second", relativePath: "B", data: bytes,
                                             requestedCapabilities: [.machOHeader, .objectiveCMetadata])
        let result = try await coordinator.execute(expanded, for: .e3PluginAnalysis).report
        XCTAssertTrue(result.availableCapabilities.contains(.machOHeader))
        XCTAssertTrue(result.availableCapabilities.contains(.objectiveCMetadata))
        let requests = await core.requestedCapabilitySets()
        XCTAssertEqual(requests.count, 2)
        XCTAssertEqual(requests[0], [.machOHeader])
        XCTAssertEqual(requests[1], [.objectiveCMetadata])
        XCTAssertEqual(result.inputID, "second")
        XCTAssertEqual(result.relativePath, "B")

        let reopened = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let digest = SHA256Hasher.hash(bytes)
        let persistedMachO = try await reopened.find(domain: .machO,
            contentSHA256: digest, analyzerVersion: "build78-recording-core/1",
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            requiredCapabilities: [.machOHeader], now: Date())
        let persistedObjectiveC = try await reopened.find(domain: .objectiveCRuntime,
            contentSHA256: digest, analyzerVersion: "build78-recording-core/1",
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            requiredCapabilities: [.objectiveCMetadata], now: Date())
        XCTAssertNotNil(persistedMachO)
        XCTAssertNotNil(persistedObjectiveC)
        XCTAssertEqual(persistedMachO?.capabilities, [.machOHeader])
        XCTAssertEqual(persistedObjectiveC?.capabilities, [.objectiveCMetadata])
    }


    func testCrossConsumerDisjointCapabilityPartitionsAreCanonicallyReused() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build78-cross-consumer-\\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let core = Build78RecordingCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository,
            analyzerVersion: "build78-recording-core/1")
        let bytes = Data([0xFE, 0xED, 0xFA, 0xCF, 0x11, 0x22])
        let header = BinaryAnalysisRequest(inputID: "app-path", relativePath: "A/A", data: bytes,
            requestedCapabilities: [.machOHeader])
        let sections = BinaryAnalysisRequest(inputID: "plugin-path", relativePath: "B/B.dylib", data: bytes,
            requestedCapabilities: [.sections])
        _ = try await coordinator.execute(header, for: .applicationInventoryScanner)
        _ = try await coordinator.execute(sections, for: .e1InputProcessing)
        let combined = BinaryAnalysisRequest(inputID: "third-consumer", relativePath: "C/C", data: bytes,
            requestedCapabilities: [.machOHeader, .sections])
        let result = try await coordinator.execute(combined, for: .e3PluginAnalysis).report
        XCTAssertEqual(result.inputID, "third-consumer")
        XCTAssertTrue(result.availableCapabilities.isSuperset(of: [.machOHeader, .sections]))
        let callSets = await core.requestedCapabilitySets()
        XCTAssertEqual(callSets.count, 2, "third consumer must reuse both persisted partitions")
        let records = try await repository.findAllCoverage(domain: .machO,
            contentSHA256: SHA256Hasher.hash(bytes), analyzerVersion: "build78-recording-core/1",
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion, now: Date())
        XCTAssertTrue(records.contains { $0.capabilities == [.machOHeader] })
        XCTAssertTrue(records.contains { $0.capabilities.contains(.sections) })
    }

    func testForceRefreshBypassesFreshPersistentEvidence() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build78-refresh-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let core = Build78RecordingCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository,
            analyzerVersion: "build78-recording-core/1")
        let bytes = Data([1, 2, 3])
        let broadRequest = BinaryAnalysisRequest(inputID: "refresh", relativePath: "X", data: bytes,
                                                 requestedCapabilities: [.machOHeader, .sections])
        _ = try await coordinator.execute(broadRequest, for: .e1InputProcessing)
        let narrowRefresh = broadRequest.requesting([.machOHeader])
        _ = try await coordinator.execute(narrowRefresh, for: .applicationInventoryScanner, mode: .forceRefresh)
        _ = try await coordinator.execute(broadRequest, for: .pluginInventoryScanner)
        let requests = await core.requestedCapabilitySets()
        XCTAssertEqual(requests.count, 2)
        XCTAssertEqual(requests[0], [.machOHeader, .sections])
        XCTAssertEqual(requests[1], [.machOHeader])
        let retained = try await repository.findAllCoverage(domain: .machO,
            contentSHA256: SHA256Hasher.hash(Data([1, 2, 3])),
            analyzerVersion: "build78-recording-core/1",
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion, now: Date())
        XCTAssertGreaterThanOrEqual(retained.count, 1)
        XCTAssertTrue(retained.contains { $0.capabilities.contains(.sections) })
    }

    func testEvidenceRemainsReusableBeyondFormerTTLAndCarriesScanSessionProvenance() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build78-r1-session-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let core = Build78RecordingCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository,
            analyzerVersion: "build78-recording-core/1")
        let bytes = Data([4, 5, 6, 7])
        let session = BinaryIntelligenceScanSession(identifier: "scan-001", startedAt: Date(timeIntervalSince1970: 1_700_000_000), trigger: .pageEntry)
        let context = BinaryIntelligenceEvidenceContext(scanSession: session, targetIdentity: "com.example.target", source: "applicationInventoryScanner")
        let request = BinaryAnalysisRequest(inputID: "app-a", relativePath: "AppA/AppA", data: bytes,
            requestedCapabilities: [.machOHeader], evidenceContext: context)
        _ = try await coordinator.execute(request, for: .applicationInventoryScanner)

        let digest = SHA256Hasher.hash(bytes)
        let farFuture = Date(timeIntervalSince1970: 2_200_000_000)
        let hit = try await repository.find(domain: .machO, contentSHA256: digest,
            analyzerVersion: "build78-recording-core/1", schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            requiredCapabilities: [.machOHeader], now: farFuture)
        XCTAssertNotNil(hit, "identity-validated evidence must not expire by wall-clock TTL")
        XCTAssertEqual(hit?.freshnessMode, .identityValidated)
        XCTAssertEqual(hit?.scanSessionID, "scan-001")
        XCTAssertEqual(hit?.scanSessionStartedAt, session.startedAt)
        XCTAssertEqual(hit?.targetIdentity, "com.example.target")
        XCTAssertEqual(hit?.evidenceSource, "applicationInventoryScanner")
        XCTAssertEqual(hit?.expiresAt, .distantFuture)

        let secondSession = BinaryIntelligenceScanSession(identifier: "scan-002", startedAt: farFuture, trigger: .userRefresh)
        try await repository.registerScanSession(secondSession)
        let stillValid = try await repository.find(domain: .machO, contentSHA256: digest,
            analyzerVersion: "build78-recording-core/1", schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            requiredCapabilities: [.machOHeader], now: farFuture)
        XCTAssertNotNil(stillValid, "a new scan session must not invalidate older content-identical evidence")
        let calls = await core.requestedCapabilitySets().count
        XCTAssertEqual(calls, 1)
    }

    func testExplicitInvalidationForcesOnlyMatchingEvidenceToBeReanalyzed() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build78-r1-invalidate-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let core = Build78RecordingCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository,
            analyzerVersion: "build78-recording-core/1")
        let bytes = Data([8, 9, 10])
        let request = BinaryAnalysisRequest(inputID: "plugin-a", relativePath: "Plugin.dylib", data: bytes,
            requestedCapabilities: [.machOHeader])
        _ = try await coordinator.execute(request, for: .pluginInventoryScanner)
        try await repository.invalidate(domain: .machO, contentSHA256: SHA256Hasher.hash(bytes), reason: "file identity changed during revalidation", at: .now)
        _ = try await coordinator.execute(request, for: .e3PluginAnalysis)
        let calls = await core.requestedCapabilitySets().count
        XCTAssertEqual(calls, 2)
    }

    func testRefreshingMachODoesNotInvalidateObjectiveCRuntimeDomain() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build78-domain-isolation-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let core = Build78RecordingCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository,
            analyzerVersion: "build78-recording-core/1")
        let broad = BinaryAnalysisRequest(inputID: "domains", relativePath: "D", data: Data([7, 8, 9]),
            requestedCapabilities: [.machOHeader, .objectiveCMetadata])
        _ = try await coordinator.execute(broad, for: .e1InputProcessing)
        _ = try await coordinator.execute(broad.requesting([.machOHeader]), for: .applicationInventoryScanner, mode: .forceRefresh)
        let reused = try await coordinator.execute(broad, for: .pluginInventoryScanner).report
        XCTAssertTrue(reused.availableCapabilities.contains(.machOHeader))
        XCTAssertTrue(reused.availableCapabilities.contains(.objectiveCMetadata))
        let requests = await core.requestedCapabilitySets()
        XCTAssertEqual(requests.count, 2)
        XCTAssertEqual(requests[1], [.machOHeader])
    }

    func testIdenticalConcurrentRequestsAreCoalesced() async throws {
        let core = Build78RecordingCore(delayNanoseconds: 100_000_000)
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core)
        let request = BinaryAnalysisRequest(inputID: "same", relativePath: "same", data: Data([9, 8, 7]),
                                            requestedCapabilities: [.machOHeader, .loadCommands])
        async let first = coordinator.execute(request, for: .e1InputProcessing)
        async let second = coordinator.execute(request, for: .e3PluginAnalysis)
        let results = try await (first, second)
        XCTAssertEqual(results.0.report.availableCapabilities, results.1.report.availableCapabilities)
        let calls = await core.requestedCapabilitySets().count
        XCTAssertEqual(calls, 1)
    }


}

private actor Build78RecordingCore: BinaryIntelligencePort {
    private var requests: [Set<BinaryAnalysisCapability>] = []
    private let delayNanoseconds: UInt64
    init(delayNanoseconds: UInt64 = 0) { self.delayNanoseconds = delayNanoseconds }

    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        requests.append(request.requestedCapabilities)
        if delayNanoseconds > 0 { try await Task.sleep(nanoseconds: delayNanoseconds) }
        return BinaryEvidenceReport(schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            inputID: request.inputID, relativePath: request.relativePath, byteCount: UInt64(request.data.count),
            contentSHA256: SHA256Hasher.hash(request.data), origin: .fileBytes, confidence: .observed,
            sliceCount: 0, architectures: [], isUniversal: false, slices: [], diagnostics: [],
            analyzerVersion: "build78-recording-core/1", availableCapabilities: request.requestedCapabilities,
            unavailableCapabilities: [])
    }
    func requestedCapabilitySets() -> [Set<BinaryAnalysisCapability>] { requests }
}
