import XCTest
@testable import InjectManager

final class Build79BICAnalysisPolicyTests: XCTestCase {
    func testScannerDefaultsToBoundedDiscoveryPolicy() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "app", relativePath: "App", data: Data([1, 2, 3]))
        let decision = try policy.evaluate(request: request, consumer: .applicationInventoryScanner,
            capabilities: [.machOHeader, .universalBinary, .loadCommands, .sections, .dependencies, .objectiveCSections],
            mode: .readThrough)
        XCTAssertEqual(decision.level, .inventoryDiscovery)
        XCTAssertEqual(decision.limits.maximumCapabilities, BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count)
        XCTAssertEqual(decision.limits.maximumConcurrentAnalyses, 2)
    }

    func testDetailAndInjectionPreparationHaveDistinctBudgets() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "target", relativePath: "Target", data: Data([1]))
        let detail = try policy.evaluate(request: request, consumer: .applicationDetail,
            capabilities: [.machOHeader], mode: .readThrough)
        let deep = try policy.evaluate(request: request, consumer: .injectionPreparation,
            capabilities: [.machOHeader], mode: .readThrough)
        XCTAssertEqual(detail.level, .detailEnrichment)
        XCTAssertEqual(deep.level, .injectionPreparation)
        XCTAssertEqual(deep.limits.maximumConcurrentAnalyses, 1)
        XCTAssertGreaterThan(deep.limits.maximumInputBytes, detail.limits.maximumInputBytes)
    }

    func testDiscoveryCannotRequestBackgroundForceRefresh() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "plugin", relativePath: "Plugin", data: Data([1]),
            requestPriority: .background)
        XCTAssertThrowsError(try policy.evaluate(request: request, consumer: .pluginInventoryScanner,
            capabilities: [.machOHeader], mode: .forceRefresh)) { error in
            XCTAssertEqual(error as? BinaryIntelligenceError,
                .policyRejected("后台库存发现请求不得强制刷新；用户刷新或明确深度任务可申请 Force Refresh。"))
        }
    }

    func testAdvancedPointerOwnershipCannotEnterCanonicalMachORequest() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "binary", relativePath: "Binary", data: Data([1]))
        XCTAssertThrowsError(try policy.evaluate(request: request, consumer: .e3PluginAnalysis,
            capabilities: [.pointerOwnership], mode: .readThrough))
    }

    func testConsumerCannotSelfPromoteItsAnalysisLevel() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "app", relativePath: "App", data: Data([1]),
            requestedCapabilities: [.machOHeader], requestedAnalysisLevel: .injectionPreparation)
        XCTAssertThrowsError(try policy.evaluate(request: request, consumer: .applicationInventoryScanner,
            capabilities: [.machOHeader], mode: .readThrough))
    }

    func testDyldCacheHasIndependentLargeInputAndSingleConcurrencyBudget() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "cache", relativePath: "dyld", data: Data([1]))
        let decision = try policy.evaluate(request: request, consumer: .dyldCacheScanner,
            capabilities: [.dyldSharedCache], mode: .readThrough)
        XCTAssertEqual(decision.level, .dyldCacheAnalysis)
        XCTAssertEqual(decision.limits.maximumConcurrentAnalyses, 1)
        XCTAssertGreaterThan(decision.limits.maximumInputBytes, 1024 * 1024 * 1024)
    }

    func testExpiredCooperativeDeadlineIsRejectedByCore() async throws {
        let request = BinaryAnalysisRequest(inputID: "expired", relativePath: "Binary", data: Data([1]))
            .withDeadline(Date(timeIntervalSince1970: 1))
        do {
            _ = try await DefaultBinaryIntelligenceCore().analyze(request)
            XCTFail("Expired analysis deadline must fail closed")
        } catch let error as BinaryIntelligenceError {
            guard case .policyRejected = error else { return XCTFail("Unexpected error: \(error)") }
        }
    }

    func testScannerMayExecuteTheFullCanonicalMachOAndObjectiveCCapabilitySurface() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "scanner", relativePath: "App", data: Data([1]))
        let capabilities = BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities
        let decision = try policy.evaluate(request: request, consumer: .applicationInventoryScanner,
            capabilities: capabilities, mode: .readThrough)
        XCTAssertEqual(decision.limits.maximumCapabilities, capabilities.count)
        XCTAssertEqual(capabilities.count, decision.limits.maximumCapabilities)
    }

    func testScannerCannotExecuteAdvancedPointerOwnershipThroughGenericEvidenceAPI() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "scanner", relativePath: "App", data: Data([1]))
        XCTAssertThrowsError(try policy.evaluate(request: request, consumer: .applicationInventoryScanner,
            capabilities: [.pointerOwnership], mode: .readThrough))
    }

    func testExecutionSchedulerReleasesCancelledWaiter() async throws {
        let scheduler = BinaryIntelligenceExecutionScheduler()
        try await scheduler.acquire(limit: 1, priority: .normal)
        let waiting = Task {
            try await scheduler.acquire(limit: 1, priority: .critical)
            await scheduler.release()
        }
        try await Task.sleep(nanoseconds: 20_000_000)
        waiting.cancel()
        do { try await waiting.value; XCTFail("Waiting analysis should observe cancellation") }
        catch is CancellationError { }
        await scheduler.release()
        try await scheduler.acquire(limit: 1, priority: .userInitiated)
        await scheduler.release()
    }

    func testValidCachedEvidenceRemainsReadableWhenFreshAnalysisWouldBeDenied() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build79-ReadPolicy-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let spy = PolicyCountingBinaryPort()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: spy, evidenceRepository: repository, analyzerVersion: "test")
        let capabilities: Set<BinaryAnalysisCapability> = [
            .machOHeader, .universalBinary, .loadCommands, .sections, .dependencies,
            .objectiveCSections, .objectiveCMetadata
        ]
        let bytes = Data([0xCA, 0xFE, 0xBA, 0xBE, 9])
        let request = BinaryAnalysisRequest(inputID: "target", relativePath: "Target", data: bytes,
            requestedCapabilities: capabilities)
        _ = try await coordinator.execute(request, for: .e3PluginAnalysis)
        let cached = try await coordinator.execute(request, for: .applicationInventoryScanner).report
        XCTAssertEqual(cached.availableCapabilities, capabilities)
        let count = await spy.analysisCount()
        XCTAssertEqual(count, 1, "the scanner must read canonical evidence without re-entering the execution policy")
    }

    func testDyldCacheCapabilityCannotBeMixedIntoGenericMachORequest() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "mixed", relativePath: "Binary", data: Data([1]))
        XCTAssertThrowsError(try policy.evaluate(request: request, consumer: .e1InputProcessing,
            capabilities: [.machOHeader, .dyldSharedCache], mode: .readThrough))
    }

    func testBusinessConsumerGetsDyldDomainBudgetWithoutChangingConsumerIdentity() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "e1-cache", relativePath: "Cache", data: Data([1]))
        let decision = try policy.evaluate(request: request, consumer: .e1InputProcessing,
            capabilities: [.dyldSharedCache], mode: .readThrough)
        XCTAssertEqual(decision.level, .businessDemand)
        XCTAssertEqual(decision.limits.maximumConcurrentAnalyses, 1)
        XCTAssertEqual(decision.limits.maximumInputBytes, 8 * 1024 * 1024 * 1024)
    }

    func testAllNineBusinessConsumersCanRequestFullCapabilitySet() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "business", relativePath: "Binary", data: Data([1]))
        let consumers: [BinaryIntelligenceConsumer] = [
            .e1InputProcessing, .e2DEBConversion, .e3PluginAnalysis, .e4ApplicationAnalysis,
            .e5PlistConfiguration, .e6ManagedInstallation, .e7EnvironmentAnalysis,
            .e8InventoryManagement, .e9RepositoryManagement
        ]
        for consumer in consumers {
            let decision = try policy.evaluate(request: request, consumer: consumer,
                capabilities: Set(BinaryAnalysisCapability.allCases.filter { $0 != .pointerOwnership && $0 != .dyldSharedCache }), mode: .readThrough)
            XCTAssertEqual(decision.level, .businessDemand)
        }
    }
}


private actor PolicyCountingBinaryPort: BinaryIntelligencePort {
    private var count = 0
    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        count += 1
        return BinaryEvidenceReport(schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            inputID: request.inputID, relativePath: request.relativePath, byteCount: UInt64(request.data.count),
            contentSHA256: nil, origin: .fileBytes, confidence: .observed, sliceCount: 0,
            architectures: [], isUniversal: false, slices: [], diagnostics: [], analyzerVersion: "test",
            availableCapabilities: request.requestedCapabilities, unavailableCapabilities: [])
    }
    func analysisCount() -> Int { count }
}
