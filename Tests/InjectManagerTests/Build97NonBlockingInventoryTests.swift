import XCTest
@testable import InjectManager

final class Build97NonBlockingInventoryTests: XCTestCase {
    func testMachODirectoryTraversalStopsAtConfiguredEntryBudgetAndReportsIncompleteCoverage() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build97-Traversal-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let bundle = root.appendingPathComponent("Target.app", isDirectory: true)
        try FileManager.default.createDirectory(at: bundle, withIntermediateDirectories: true)
        for index in 0..<5 {
            let data = Data([0xcf, 0xfa, 0xed, 0xfe, UInt8(index), 0, 0, 0])
            try data.write(to: bundle.appendingPathComponent("Image\(index).dylib"))
        }
        let gateway = BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore())
        let discovery = DefaultInventoryBinaryDiscovery(gateway: gateway,
            maximumConcurrentImageAnalyses: 2, maximumTraversalEntriesPerBundle: 2,
            maximumTraversalDepth: 8, maximumTraversalDuration: 10,
            maximumMachOFilesPerBundle: 10)
        let app = InventoryApplication(bundleIdentifier: "com.example.target", displayName: "Target",
            bundlePath: bundle.path, isSystemApplication: false, isVerified: true)
        let result = await discovery.enrich(applications: [app], plugins: [],
            scanSession: BinaryIntelligenceScanSession(trigger: .pageEntry))
        XCTAssertTrue(result.warnings.contains { $0.contains("目录项达到上限") }, result.warnings.joined(separator: "\n"))
        XCTAssertEqual(result.applications.count, 1, "BIC evidence truncation must not delete the E8 inventory identity")
    }

    func testApplicationScannerCancellationPropagatesToDetachedWorker() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build97-Cancel-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        for index in 0..<4_000 {
            try FileManager.default.createDirectory(at: root.appendingPathComponent("entry-\(index)"), withIntermediateDirectories: false)
        }
        let scanner = BoundedApplicationInventoryScanner(roots: [root.path], requiredRoots: [], maximumApplicationBundles: 20_000)
        let task = Task { try await scanner.scan() }
        await Task.yield()
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("Cancellation must propagate instead of waiting for detached directory discovery")
        } catch is CancellationError {
            // Expected: the parent cancellation handler cancels and awaits the detached worker.
        }
    }

    func testSharedBICInputBudgetBoundsCombinedAPPAndPluginBuffers() async throws {
        let budget = InventoryBICInputByteBudget(capacity: 100)
        try await budget.acquire(70)
        let second = Task {
            try await budget.acquire(70)
            await budget.release(70)
        }
        try await Task.sleep(nanoseconds: 20_000_000)
        let reservedWhileSecondWaits = await budget.reservedBytes()
        XCTAssertEqual(reservedWhileSecondWaits, 70, "second image must wait rather than exceed the shared byte ceiling")
        await budget.release(70)
        try await second.value
        let reservedAfterCompletion = await budget.reservedBytes()
        XCTAssertEqual(reservedAfterCompletion, 0)
    }

    func testInventoryAnalysisConcurrencyIsBoundedToTwoWorkers() throws {
        let policy = BinaryIntelligenceAnalysisPolicy()
        let request = BinaryAnalysisRequest(inputID: "app", relativePath: "App", data: Data([1, 2, 3]))
        let app = try policy.evaluate(request: request, consumer: .applicationInventoryScanner,
            capabilities: [.machOHeader], mode: .readThrough)
        let plugin = try policy.evaluate(request: request, consumer: .pluginInventoryScanner,
            capabilities: [.machOHeader], mode: .readThrough)
        XCTAssertEqual(app.limits.maximumConcurrentAnalyses, 2)
        XCTAssertEqual(plugin.limits.maximumConcurrentAnalyses, 2)
    }
}
