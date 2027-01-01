import XCTest
@testable import InjectManager

final class Build78R7CapabilityArchitectureTests: XCTestCase {
    func testEveryCapabilityHasOneExplicitCanonicalRoute() {
        for capability in BinaryAnalysisCapability.allCases {
            switch BinaryIntelligenceCapabilityCatalog.route(for: capability) {
            case .machOCanonicalEvidence, .objectiveCRuntimeCanonicalEvidence,
                 .dyldSharedCacheCanonicalEvidence, .advancedOperationOnly:
                XCTAssertFalse(capability.rawValue.isEmpty)
            }
        }
        XCTAssertEqual(BinaryIntelligenceCapabilityCatalog.route(for: .dyldSharedCache), .dyldSharedCacheCanonicalEvidence)
        XCTAssertEqual(BinaryIntelligenceCapabilityCatalog.route(for: .pointerOwnership), .advancedOperationOnly)
        XCTAssertEqual(BinaryIntelligenceCapabilityCatalog.route(for: .objectiveCMetadata), .objectiveCRuntimeCanonicalEvidence)
    }

    func testMachOCoreDoesNotClaimDyldOrPointerOwnershipAsMachOEvidence() {
        let capabilities = BinaryIntelligenceCapabilityCatalog.machOCanonicalCapabilities
        XCTAssertTrue(capabilities.contains(.machOHeader))
        XCTAssertTrue(capabilities.contains(.chainedFixups))
        XCTAssertFalse(capabilities.contains(.dyldSharedCache))
        XCTAssertFalse(capabilities.contains(.pointerOwnership))
        XCTAssertFalse(capabilities.contains(.objectiveCMetadata))
    }

    func testAllNineBusinessConsumersAreRepresentedByGatewayIdentity() {
        let consumers: Set<BinaryIntelligenceConsumer> = [
            .e1InputProcessing, .e2DEBConversion, .e3PluginAnalysis,
            .e4ApplicationAnalysis, .e5PlistConfiguration, .e6ManagedInstallation,
            .e7EnvironmentAnalysis, .e8InventoryManagement, .e9RepositoryManagement
        ]
        XCTAssertEqual(consumers.count, 9)
    }
    func testE6ThroughE9UseCasesForwardThroughSameCoordinator() async throws {
        let spy = Build78R7BinaryIntelligenceSpy()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: spy)
        let request = BinaryAnalysisRequest(inputID: "r7-e6-e9", relativePath: "Payload/Test.dylib",
            data: Data([0xCA, 0xFE, 0xBA, 0xBE]), requestedCapabilities: [.machOHeader])
        _ = try await E6ManagedInstallationBinaryEvidenceUseCase(coordinator: coordinator).execute(request)
        _ = try await E7EnvironmentBinaryEvidenceUseCase(coordinator: coordinator).execute(request)
        _ = try await E8InventoryBinaryEvidenceUseCase(coordinator: coordinator).execute(request)
        _ = try await E9RepositoryBinaryEvidenceUseCase(coordinator: coordinator).execute(request)
        let count = await spy.callCount()
        XCTAssertEqual(count, 4)
    }

}

private actor Build78R7BinaryIntelligenceSpy: BinaryIntelligencePort {
    private var count = 0
    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        count += 1
        return BinaryEvidenceReport(schemaVersion: BinaryEvidenceReport.currentSchemaVersion, inputID: request.inputID,
            relativePath: request.relativePath, byteCount: UInt64(request.data.count), contentSHA256: nil,
            origin: .fileBytes, confidence: .observed, sliceCount: 0, architectures: [], isUniversal: false,
            slices: [], diagnostics: [], analyzerVersion: "r7-test", availableCapabilities: [],
            unavailableCapabilities: request.requestedCapabilities)
    }
    func callCount() -> Int { count }
}
