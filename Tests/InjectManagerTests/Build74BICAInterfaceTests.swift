import XCTest
@testable import InjectManager

final class Build74BICAInterfaceTests: XCTestCase {
    func testE2ThroughE5UseCasesForwardRequestsThroughSharedCoordinator() async throws {
        let spy = Build74BinaryIntelligenceSpy()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: spy)
        let request = BinaryAnalysisRequest(inputID: "build74-interface-test", relativePath: "Payload/Test.dylib",
                                            data: Data([0xCA, 0xFE, 0xBA, 0xBE]),
                                            requestedCapabilities: [.machOHeader])

        let e2 = try await E2ConversionBinaryEvidenceUseCase(coordinator: coordinator).execute(request)
        let e3 = try await E3PluginBinaryEvidenceUseCase(coordinator: coordinator).execute(request)
        let e4 = try await E4ApplicationBinaryEvidenceUseCase(coordinator: coordinator).execute(request)
        let e5 = try await E5PlistConfigurationBinaryEvidenceUseCase(coordinator: coordinator).execute(request)

        XCTAssertEqual([e2.inputID, e3.inputID, e4.inputID, e5.inputID], Array(repeating: request.inputID, count: 4))
        let callCount = await spy.callCount()
        let receivedInputIDs = await spy.receivedInputIDs()
        XCTAssertEqual(callCount, 4)
        XCTAssertEqual(receivedInputIDs, Array(repeating: request.inputID, count: 4))
    }

    func testE1FullAnalysisRequestsMachOAndObjectiveCThroughSharedCoordinator() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build75-e1-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = try XCTUnwrap(TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3")))
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("staging"), jobs: jobs)
            .accept([source], suggestedTargetBundleIdentifier: nil)
        let spy = Build74BinaryIntelligenceSpy()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: spy)
        let service = E1PackageAnalysisService(binaryEvidenceProvider: coordinator, dyldCacheGateway: coordinator, jobs: jobs)

        _ = try await service.analyze(intake, depth: .full)

        let requests = await spy.receivedRequests()
        let request = try XCTUnwrap(requests.first)
        XCTAssertTrue(request.requestedCapabilities.contains(.machOHeader))
        XCTAssertTrue(request.requestedCapabilities.contains(.loadCommands))
        XCTAssertTrue(request.requestedCapabilities.contains(.objectiveCSections))
        XCTAssertTrue(request.requestedCapabilities.contains(.objectiveCMetadata))
        XCTAssertTrue(request.requestedCapabilities.contains(.chainedFixups))
        XCTAssertTrue(request.requestedCapabilities.contains(.linkEdit))
    }

    func testRealMachODeepReportFlowsThroughE1CoordinatorWithObjectiveCAndLinkEdit() async throws {
        let fixture = try XCTUnwrap(TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        let data = try Data(contentsOf: fixture)
        let coordinator = BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore())
        let request = BinaryAnalysisRequest(inputID: "build75-e1-real-macho", relativePath: "Payload/BDTBNoAds.dylib",
            data: data, expectedSHA256: SHA256Digest.hex(data), requestedCapabilities: [
                .machOHeader, .universalBinary, .loadCommands, .sections, .dependencies,
                .symbolTable, .exports, .binds, .linkEdit, .chainedFixups,
                .objectiveCSections, .objectiveCMetadata
            ])

        let report = try await E1InputBinaryEvidenceUseCase(coordinator: coordinator).execute(request)

        let slice = try XCTUnwrap(report.slices.first)
        XCTAssertTrue(report.availableCapabilities.contains(.machOHeader))
        XCTAssertTrue(report.availableCapabilities.contains(.objectiveCMetadata))
        XCTAssertTrue(report.availableCapabilities.contains(.linkEdit))
        XCTAssertGreaterThan(slice.objectiveCMetadata?.parsedClassCount ?? 0, 0)
        XCTAssertGreaterThan(slice.objectiveCMetadata?.parsedProtocolCount ?? 0, 0)
        XCTAssertGreaterThan(slice.objectiveCMetadata?.objects.flatMap(\.methods).count ?? 0, 0)
        XCTAssertGreaterThan(slice.linkEdit?.symbols.count ?? 0, 0)
    }

    func testCoordinatorPreservesConsumerRoutingContextAndTechnicalReport() async throws {
        let spy = Build74BinaryIntelligenceSpy()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: spy)
        let request = BinaryAnalysisRequest(inputID: "consumer-context", relativePath: "A.dylib", data: Data([1]))

        let delivery = try await coordinator.execute(request, for: .e5PlistConfiguration)

        XCTAssertEqual(delivery.consumer, .e5PlistConfiguration)
        XCTAssertEqual(delivery.report.inputID, request.inputID)
        XCTAssertEqual(delivery.report.analyzerVersion, "build74-test-spy")
    }
}

private actor Build74BinaryIntelligenceSpy: BinaryIntelligencePort {
    private var inputs: [String] = []
    private var requests: [BinaryAnalysisRequest] = []
    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        inputs.append(request.inputID)
        requests.append(request)
        return BinaryEvidenceReport(schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
                                    inputID: request.inputID, relativePath: request.relativePath,
                                    byteCount: UInt64(request.data.count), contentSHA256: nil,
                                    origin: .fileBytes, confidence: .observed, sliceCount: 0,
                                    architectures: [], isUniversal: false, slices: [], diagnostics: [],
                                    analyzerVersion: "build74-test-spy", availableCapabilities: [],
                                    unavailableCapabilities: request.requestedCapabilities)
    }
    func callCount() -> Int { inputs.count }
    func receivedRequests() -> [BinaryAnalysisRequest] { requests }
    func receivedInputIDs() -> [String] { inputs }
}
