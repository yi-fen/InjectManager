import XCTest
@testable import InjectManager

/// Cross-consumer integration: a real DEB payload is safely staged without BIC,
/// Scanner persists its Mach-O evidence to SQLite, and E1 then consumes that
/// same content identity through the shared coordinator without re-analysis.
final class Build119ScannerE1DEBBICEvidenceIntegrationTests: XCTestCase {
    func testScannerEvidenceFromRealDEBPayloadIsReusedByE1AcrossSQLiteBoundary() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("Build119-Scanner-E1-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let deb = TestFixtures.url("Build38-DEB/real-plugin-with-macho.deb")
        let validator = DEBArchiveValidator()
        let inspectedEvidence = try await validator.deeplyInspect(deb)
        XCTAssertEqual(inspectedEvidence.integrity, .complete, inspectedEvidence.diagnostics.joined(separator: "\n"))
        XCTAssertEqual(inspectedEvidence.businessType, .plugin)
        let initialEvidence = sealed(inspectedEvidence)
        let extraction = try await validator.extractVerifiedPluginPayload(from: deb,
            expectedEvidence: initialEvidence, to: root.appendingPathComponent("payload", isDirectory: true))
        let machO = try XCTUnwrap(extraction.components.first { $0.kind == .dynamicLibrary || $0.kind == .machO })
        let binaryURL = extraction.extractionRoot.appendingPathComponent(machO.relativePath)
        let binaryBytes = try Data(contentsOf: binaryURL)
        let expectedDigest = try XCTUnwrap(machO.sha256)
        XCTAssertEqual(SHA256Hasher.hash(binaryBytes), expectedDigest)

        let bicDatabaseURL = root.appendingPathComponent("BICSharedTechnical.sqlite3")
        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: bicDatabaseURL)
        let core = Build119CountingBinaryCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository)

        // Scanner is the first BIC consumer of this exact payload Mach-O.
        let app = InventoryApplication(bundleIdentifier: "com.build119.realdeb", displayName: "Real DEB Payload",
            bundlePath: extraction.extractionRoot.path, isSystemApplication: false, isVerified: true,
            executableName: URL(fileURLWithPath: machO.relativePath).lastPathComponent,
            executablePath: binaryURL.path)
        let scanner = DefaultInventoryBinaryDiscovery(gateway: coordinator)
        let scan = await scanner.enrich(applications: [app], plugins: [],
            scanSession: BinaryIntelligenceScanSession(identifier: "build119-real-deb-scanner", trigger: .pageEntry))
        XCTAssertEqual(scan.presentationByOwner["app:com.build119.realdeb"]?.count, 1)
        let countAfterScanner = await core.analysisCount()
        XCTAssertEqual(countAfterScanner, 1, "Scanner must perform the initial technical analysis once")

        // Reopen the SQLite repository to prove E1 consumes persisted evidence,
        // not an in-memory result retained by Scanner or the coordinator.
        let reopenedRepository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: bicDatabaseURL)
        let e1Coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: reopenedRepository)
        let e1 = await DEBIntegrityInspectionService(binaryEvidenceProvider: e1Coordinator).inspect(deb)
        XCTAssertEqual(e1.integrity, .complete, e1.diagnostics.joined(separator: "\n"))
        let e1Component = try XCTUnwrap(e1.components.first { $0.sha256 == expectedDigest })
        XCTAssertNotNil(e1Component.binaryEvidence, "E1 must receive the persisted Scanner evidence")
        XCTAssertTrue(e1Component.binaryEvidence?.availableCapabilities.isSuperset(of: [
            .machOHeader, .universalBinary, .loadCommands, .sections, .dependencies,
            .symbolTable, .exports, .binds, .linkEdit, .chainedFixups,
            .objectiveCSections, .objectiveCMetadata
        ]) == true, "E1 must receive the full requested capability coverage")
        let countAfterE1 = await core.analysisCount()
        XCTAssertEqual(countAfterE1, countAfterScanner,
            "E1 must reuse Scanner's persisted evidence and must not invoke BIC Core again")

        let persisted = try await reopenedRepository.findAllCoverage(domain: .machO,
            contentSHA256: expectedDigest, analyzerVersion: DefaultBinaryIntelligenceCore.analyzerVersion,
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion, now: .now)
        XCTAssertFalse(persisted.isEmpty, "Mach-O evidence must remain in BIC technical SQLite")
        XCTAssertTrue(persisted.contains { $0.capabilities.contains(.machOHeader) })
    }

    func testScannerPartialCoverageIsIncrementallyCompletedByE1WithoutRepeatingExistingCapability() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("Build119-Partial-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let deb = TestFixtures.url("Build38-DEB/real-plugin-with-macho.deb")
        let inspected = try await DEBArchiveValidator().deeplyInspect(deb)
        let initial = sealed(inspected)
        let extraction = try await DEBArchiveValidator().extractVerifiedPluginPayload(from: deb,
            expectedEvidence: initial, to: root.appendingPathComponent("payload", isDirectory: true))
        let component = try XCTUnwrap(extraction.components.first { $0.kind == .dynamicLibrary || $0.kind == .machO })
        let binaryURL = extraction.extractionRoot.appendingPathComponent(component.relativePath)
        let bytes = try Data(contentsOf: binaryURL)
        let digest = SHA256Hasher.hash(bytes)

        let repository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("BICSharedTechnical.sqlite3"))
        let core = Build119CountingBinaryCore()
        let coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository)
        let partial = BinaryAnalysisRequest(inputID: "scanner-partial", relativePath: component.relativePath,
            data: bytes, expectedSHA256: digest, requestedCapabilities: [.machOHeader])
        _ = try await coordinator.execute(partial, for: .applicationInventoryScanner)
        let countAfterPartialScanner = await core.analysisCount()
        XCTAssertEqual(countAfterPartialScanner, 1)

        let e1Coordinator = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: repository)
        let e1 = await DEBIntegrityInspectionService(binaryEvidenceProvider: e1Coordinator).inspect(deb)
        XCTAssertEqual(e1.integrity, .complete, e1.diagnostics.joined(separator: "\n"))
        let report = try XCTUnwrap(e1.components.first { $0.sha256 == digest }?.binaryEvidence)
        XCTAssertTrue(report.availableCapabilities.contains(.machOHeader))
        XCTAssertTrue(report.availableCapabilities.contains(.sections))
        XCTAssertTrue(report.availableCapabilities.contains(.objectiveCMetadata))
        let requested = await core.requestedCapabilitySets()
        XCTAssertEqual(requested.count, 2, "E1 must request only one incremental completion after Scanner's partial analysis")
        XCTAssertTrue(requested[0].isSuperset(of: [.machOHeader]))
        XCTAssertFalse(requested[1].contains(.machOHeader), "Previously persisted capability must not be analyzed again")
    }

    private func sealed(_ evidence: DEBInspectionEvidence) -> DEBInspectionEvidence {
        DEBInspectionEvidence(integrity: evidence.integrity, layout: evidence.layout,
            packageIdentifier: evidence.packageIdentifier, version: evidence.version,
            architecture: evidence.architecture, hasControlArchive: evidence.hasControlArchive,
            hasPayloadArchive: evidence.hasPayloadArchive, payloadPaths: evidence.payloadPaths,
            diagnostics: evidence.diagnostics, provenance: evidence.provenance,
            layoutEvidence: evidence.layoutEvidence, semanticFindings: evidence.semanticFindings,
            evidenceDigest: evidence.calculatedEvidenceDigest, businessType: evidence.businessType,
            components: evidence.components)
    }
}

private actor Build119CountingBinaryCore: BinaryIntelligencePort {
    private let underlying = DefaultBinaryIntelligenceCore()
    private var requests: [Set<BinaryAnalysisCapability>] = []

    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        requests.append(request.requestedCapabilities)
        return try await underlying.analyze(request)
    }

    func analysisCount() -> Int { requests.count }
    func requestedCapabilitySets() -> [Set<BinaryAnalysisCapability>] { requests }
}
