import XCTest
@testable import InjectManager

final class Build131ProductionEntryIntegrationTests: XCTestCase {
    func testRepositoryManagedUpdateConsumesOneManifestBoundE1Result() throws {
        let sha = String(repeating: "a", count: 64)
        let repository = RepositoryPackageRecord(repositoryID: UUID(), repositoryName: "Test", packageIdentifier: "com.example.plugin",
            name: "Plugin", version: "1.2.0", architecture: "iphoneos-arm64", component: "main", section: nil,
            maintainer: nil, author: nil, description: nil, filename: "plugin.deb", size: 128, sha256: sha,
            depends: nil, homepage: nil, sourceURL: URL(string: "https://example.invalid/plugin.deb")!, trust: .authenticated)
        let provenance = E1RepositorySourceProvenance(repositoryPackage: repository)
        let input = E1StagedInputFile(originalName: "plugin.deb", relativePath: "plugin.deb", kind: .deb,
            byteCount: 128, sha256: sha)
        let manifest = E1InputBatchManifest(batchIdentifier: "e1-batch-build131", installJobIdentifier: "job-build131",
            suggestedTargetBundleIdentifier: nil, files: [input], repositorySourceProvenance: provenance)
        let base = DEBInspectionEvidence(integrity: .incompleteUsable, layout: .rootless,
            packageIdentifier: "com.example.plugin", version: "1.2.0", architecture: "iphoneos-arm64",
            hasControlArchive: false, hasPayloadArchive: true,
            provenance: .init(sourceSHA256: sha, sourceByteCount: 128), businessType: .plugin)
        let evidence = DEBInspectionEvidence(integrity: base.integrity, layout: base.layout,
            packageIdentifier: base.packageIdentifier, version: base.version, architecture: base.architecture,
            hasControlArchive: base.hasControlArchive, hasPayloadArchive: base.hasPayloadArchive,
            payloadPaths: base.payloadPaths, diagnostics: base.diagnostics, provenance: base.provenance,
            layoutEvidence: base.layoutEvidence, semanticFindings: base.semanticFindings,
            evidenceDigest: base.calculatedEvidenceDigest, businessType: base.businessType, components: base.components)
        let analysis = E1PackageAnalysisResult(batchIdentifier: manifest.batchIdentifier,
            installJobIdentifier: manifest.installJobIdentifier, inputManifestDigest: manifest.evidenceDigest,
            inputs: [.init(stagedRelativePath: "plugin.deb", kind: .deb, debEvidence: evidence, businessType: .plugin)],
            businessType: .plugin, components: [], diagnostics: [], batchComposition: .singleDEB,
            classificationConfidence: .decisive)

        let consumed = try ManagedRepositoryUpdateWorkflow.requireE1ManagedUpdateEvidence(analysis,
            manifest: manifest, provenance: provenance)
        XCTAssertEqual(consumed, evidence)
    }

    func testRepositoryManagedUpdateRejectsStaleOrUnboundE1Analysis() throws {
        let sha = String(repeating: "b", count: 64)
        let repository = RepositoryPackageRecord(repositoryID: UUID(), repositoryName: "Test", packageIdentifier: "com.example.plugin",
            name: "Plugin", version: "1.2.0", architecture: "iphoneos-arm64", component: "main", section: nil,
            maintainer: nil, author: nil, description: nil, filename: "plugin.deb", size: 128, sha256: sha,
            depends: nil, homepage: nil, sourceURL: URL(string: "https://example.invalid/plugin.deb")!, trust: .authenticated)
        let provenance = E1RepositorySourceProvenance(repositoryPackage: repository)
        let input = E1StagedInputFile(originalName: "plugin.deb", relativePath: "plugin.deb", kind: .deb,
            byteCount: 128, sha256: sha)
        let manifest = E1InputBatchManifest(batchIdentifier: "e1-batch-build131", installJobIdentifier: "job-build131",
            suggestedTargetBundleIdentifier: nil, files: [input], repositorySourceProvenance: provenance)
        let base = DEBInspectionEvidence(integrity: .incompleteUsable, packageIdentifier: "com.example.plugin",
            version: "1.2.0", architecture: "iphoneos-arm64", hasPayloadArchive: true,
            provenance: .init(sourceSHA256: sha, sourceByteCount: 128), businessType: .plugin)
        let evidence = DEBInspectionEvidence(integrity: base.integrity, packageIdentifier: base.packageIdentifier,
            version: base.version, architecture: base.architecture, hasPayloadArchive: true,
            provenance: base.provenance, evidenceDigest: base.calculatedEvidenceDigest, businessType: .plugin)

        let stale = E1PackageAnalysisResult(batchIdentifier: manifest.batchIdentifier,
            installJobIdentifier: manifest.installJobIdentifier, inputManifestDigest: String(repeating: "f", count: 64),
            inputs: [.init(stagedRelativePath: "plugin.deb", kind: .deb, debEvidence: evidence, businessType: .plugin)],
            businessType: .plugin, components: [], diagnostics: [], batchComposition: .singleDEB,
            classificationConfidence: .decisive)
        XCTAssertThrowsError(try ManagedRepositoryUpdateWorkflow.requireE1ManagedUpdateEvidence(stale,
            manifest: manifest, provenance: provenance))

        let unresolved = E1PackageAnalysisResult(batchIdentifier: manifest.batchIdentifier,
            installJobIdentifier: manifest.installJobIdentifier, inputManifestDigest: manifest.evidenceDigest,
            inputs: [.init(stagedRelativePath: "plugin.deb", kind: .deb, debEvidence: evidence, businessType: .plugin)],
            businessType: .plugin, components: [], diagnostics: [], batchComposition: .singleDEB,
            classificationConfidence: .insufficient)
        XCTAssertThrowsError(try ManagedRepositoryUpdateWorkflow.requireE1ManagedUpdateEvidence(unresolved,
            manifest: manifest, provenance: provenance))
    }
}

private actor Build131BinaryAnalysisCounter {
    private var value = 0
    func increment() { value += 1 }
    func count() -> Int { value }
}

private struct Build131CountingEvidenceProvider: BinaryEvidenceProviding {
    let counter: Build131BinaryAnalysisCounter
    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        await counter.increment()
        return try await DefaultBinaryIntelligenceCore().analyze(request)
    }
}

extension Build131ProductionEntryIntegrationTests {
    func testManagedPayloadExtractionConsumesE1ComponentEvidenceWithoutRunningBICAgain() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build131-E1-Extraction-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let counter = Build131BinaryAnalysisCounter()
        let provider = Build131CountingEvidenceProvider(counter: counter)
        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite")))
        let intakeService = E1InputIntakeService(stagingRoot: root.appendingPathComponent("Staged"), jobs: jobs)
        let intake = try await intakeService.accept([TestFixtures.url("Build38-DEB/real-plugin-with-macho.deb")],
            suggestedTargetBundleIdentifier: nil)
        let e1 = try await E1PackageAnalysisService(binaryEvidenceProvider: provider, dyldCacheGateway: nil,
            jobs: jobs).analyze(intake, depth: .full)
        let evidence = try XCTUnwrap(e1.inputs.first?.debEvidence)
        XCTAssertEqual(evidence.businessType, .plugin)
        let countAfterE1 = await counter.count()
        XCTAssertGreaterThan(countAfterE1, 0, "E1 should request BIC evidence for the Mach-O payload")

        let stagedDEB = intake.stagedDirectory.appendingPathComponent(intake.manifest.files[0].relativePath)
        let extraction = try await DEBArchiveValidator(binaryEvidenceProvider: provider).extractVerifiedPluginPayload(
            from: stagedDEB, expectedEvidence: evidence,
            to: intake.stagedDirectory.appendingPathComponent(".build131-payload", isDirectory: true))
        let countAfterExtraction = await counter.count()
        XCTAssertEqual(countAfterExtraction, countAfterE1,
            "E6 extraction must verify E1's SHA256/path/component evidence, not repeat BIC analysis")
        XCTAssertEqual(extraction.components, evidence.components)
    }
}
