import XCTest
@testable import InjectManager

final class Build92BICGlobalReadAndPermissionTests: XCTestCase {
    func testEveryBusinessDomainHasFullCanonicalExecutionSurfaceAndDyldCacheRequest() throws {
        let consumers: [BinaryIntelligenceConsumer] = [
            .e1InputProcessing, .e2DEBConversion, .e3PluginAnalysis, .e4ApplicationAnalysis,
            .e5PlistConfiguration, .e6ManagedInstallation, .e7EnvironmentAnalysis,
            .e8InventoryManagement, .e9RepositoryManagement
        ]
        let expected = BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.union([.dyldSharedCache])
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "target", relativePath: "Target", data: Data([1]))
        for consumer in consumers {
            XCTAssertEqual(BinaryIntelligenceAnalysisPolicy.permittedExecutionCapabilities(for: consumer), expected)
            let decision = try policy.evaluate(request: request, consumer: consumer,
                capabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities,
                mode: .readThrough)
            XCTAssertEqual(decision.level, .businessDemand)
            let cacheDecision = try policy.evaluate(request: request, consumer: consumer,
                capabilities: [.dyldSharedCache], mode: .readThrough)
            XCTAssertEqual(cacheDecision.limits.maximumConcurrentAnalyses, 1)
        }
    }

    func testBusinessDomainsHaveDistinctExecutionBudgetsWithoutReadRestrictions() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "target", relativePath: "Target", data: Data([1]))
        let e2 = try policy.evaluate(request: request, consumer: .e2DEBConversion,
            capabilities: [.machOHeader], mode: .readThrough)
        let e5 = try policy.evaluate(request: request, consumer: .e5PlistConfiguration,
            capabilities: [.machOHeader], mode: .readThrough)
        let e3 = try policy.evaluate(request: request, consumer: .e3PluginAnalysis,
            capabilities: [.machOHeader], mode: .readThrough)
        XCTAssertEqual(e2.limits.maximumConcurrentAnalyses, 1)
        XCTAssertGreaterThan(e2.limits.maximumDurationSeconds, e5.limits.maximumDurationSeconds)
        XCTAssertEqual(e3.limits.maximumCapabilities, BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count)
        XCTAssertEqual(BinaryIntelligenceAnalysisPolicy.permittedExecutionCapabilities(for: .e5PlistConfiguration),
            BinaryIntelligenceAnalysisPolicy.permittedExecutionCapabilities(for: .e3PluginAnalysis))
    }

    func testEvidenceReadAPIReturnsMachOAndObjectiveCPartitionsWithoutExecutionPolicy() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build92-BIC-Read-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("BIC.sqlite"))
        let bytes = Data([0xCA, 0xFE, 0xBA, 0xBE, 1, 2, 3, 4])
        let digest = SHA256Hasher.hash(bytes)
        let payload = Data("{}".utf8)
        try await repository.save(.init(domain: .machO, contentSHA256: digest,
            analyzerVersion: DefaultBinaryIntelligenceCore.analyzerVersion,
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion, capabilities: [.machOHeader],
            analyzedAt: Date(), expiresAt: .distantFuture, payload: payload, freshnessMode: .identityValidated))
        try await repository.save(.init(domain: .objectiveCRuntime, contentSHA256: digest,
            analyzerVersion: DefaultBinaryIntelligenceCore.analyzerVersion,
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion, capabilities: [.objectiveCMetadata],
            analyzedAt: Date(), expiresAt: .distantFuture, payload: payload, freshnessMode: .identityValidated))
        let coordinator = BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore(), evidenceRepository: repository)
        let records = try await coordinator.readAllEvidence(contentSHA256: digest, for: .e9RepositoryManagement, now: Date())
        XCTAssertEqual(Set(records.map(\.domain)), [.machO, .objectiveCRuntime])
        XCTAssertEqual(records.reduce(into: Set<BinaryAnalysisCapability>()) { $0.formUnion($1.capabilities) }, [.machOHeader, .objectiveCMetadata])
    }

    func testMalformedContentIdentityIsRejectedByBICReadAPI() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build92-BIC-Invalid-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("BIC.sqlite"))
        let coordinator = BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore(), evidenceRepository: repository)
        do {
            _ = try await coordinator.readAllEvidence(contentSHA256: "not-a-sha", for: .e1InputProcessing)
            XCTFail("Malformed content identity must be rejected")
        } catch let error as BinaryIntelligenceError {
            guard case .malformedInput = error else { return XCTFail("Unexpected error: \(error)") }
        }
    }
}

extension Build92BICGlobalReadAndPermissionTests {
    func testPageEntryScannerAutomaticallyReadsAndPersistsDyldCacheEvidence() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build92-Dyld-Scan-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let cacheURL = root.appendingPathComponent("dyld_shared_cache_arm64e")
        var data = Data(repeating: 0, count: 0x100)
        let magic = Array("dyld_v1  arm64e".utf8)
        data.replaceSubrange(0..<magic.count, with: magic)
        func put32(_ value: UInt32, _ offset: Int) {
            for index in 0..<4 { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
        }
        func put64(_ value: UInt64, _ offset: Int) {
            for index in 0..<8 { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
        }
        put32(0x80, 0x10); put32(1, 0x14); put32(2, 0x1c)
        put64(0x180000000, 0x80); put64(0x2000, 0x88); put64(0x100, 0x90)
        put32(5, 0x98); put32(5, 0x9c)
        try data.write(to: cacheURL)

        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("BIC.sqlite"))
        let gateway = BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore(), evidenceRepository: repository)
        let discovery = DefaultInventoryBinaryDiscovery(gateway: gateway,
            dyldCacheLocator: DefaultDyldSharedCacheLocator(searchDirectories: [root]))
        let session = BinaryIntelligenceScanSession(identifier: "build92-page-entry", trigger: .pageEntry)
        let reports = await discovery.analyzeSharedCaches(scanSession: session)
        XCTAssertEqual(reports.count, 1)
        XCTAssertEqual(reports.first?.mappingCount, 1)
        let record = try await repository.find(domain: .dyldSharedCache, contentSHA256: SHA256Hasher.hash(data),
            analyzerVersion: "injectmanager-dyld-cache-header/0.1.0", schemaVersion: 1,
            requiredCapabilities: [.dyldSharedCache], now: Date())
        XCTAssertEqual(record?.scanSessionID, session.identifier)
        XCTAssertEqual(record?.evidenceSource, BinaryIntelligenceConsumer.dyldCacheScanner.rawValue)
    }
}
