import XCTest
@testable import InjectManager

final class E2ConversionArchitectureTests: XCTestCase {
    private let jobID = "job-e2-build58"

    func testPreflightCompletesWithoutConverterOrMutationCapability() {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let result = E2ConversionArchitectureService().assess(taskIdentifier: "task-1", manifest: manifest,
            analysis: analysis(for: source, manifest: manifest), source: source, environment: rootHideEnvironment(),
            binaryEvidence: completeBinaryEvidence(for: source, manifest: manifest),
            packageEvidence: completePackageEvidence(for: source, manifest: manifest))
        XCTAssertEqual(result.status, .preflightComplete)
        XCTAssertTrue(result.blockReasons.isEmpty)
        XCTAssertTrue(result.isFresh(job: jobID, manifest: manifest.evidenceDigest!, e1Digest: source.evidenceDigest!,
            source: source.provenance.sourceSHA256!, environment: E2ConversionArchitectureService.environmentFingerprint(rootHideEnvironment())))
        XCTAssertTrue(result.diagnostics.joined().contains("不调用转换器"))
    }

    func testProductionEvidenceProviderBuildsJobBoundPackageEvidenceFromE1() {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let analysis = analysis(for: source, manifest: manifest)
        let provider = E2ProductionEvidenceProvider()
        let evidence = provider.packageEvidence(manifest: manifest,
            analysis: analysis, source: source)
        XCTAssertNotNil(evidence)
        XCTAssertTrue(evidence?.isBound(to: jobID, manifest: manifest.evidenceDigest!,
            e1Digest: source.evidenceDigest!, source: source.provenance.sourceSHA256!) == true)
        XCTAssertTrue(evidence?.isComplete == true)
        XCTAssertEqual(evidence?.payloadLayout, .pureVarJB)
    }

    func testProductionE1InformationalDiagnosticsDoNotInvalidateExactEvidenceBinding() {
        let original = completeRootlessPlugin()
        let source = reseal(DEBInspectionEvidence(integrity: original.integrity, layout: original.layout,
            packageIdentifier: original.packageIdentifier, version: original.version, architecture: original.architecture,
            hasControlArchive: original.hasControlArchive, hasPayloadArchive: original.hasPayloadArchive,
            payloadPaths: original.payloadPaths, diagnostics: ["E1 informational validation diagnostic"],
            provenance: original.provenance, layoutEvidence: original.layoutEvidence,
            semanticFindings: original.semanticFindings, businessType: original.businessType, components: original.components))
        let manifest = makeManifest(for: source)
        let analysis = analysis(for: source, manifest: manifest)
        let provider = E2ProductionEvidenceProvider()
        let package = provider.packageEvidence(manifest: manifest, analysis: analysis, source: source)
        let result = E2ConversionArchitectureService().assess(taskIdentifier: "task-informational-diagnostics",
            manifest: manifest, analysis: analysis, source: source, environment: rootHideEnvironment(),
            binaryEvidence: completeBinaryEvidence(for: source, manifest: manifest), packageEvidence: package)
        XCTAssertEqual(result.status, .preflightComplete)
        XCTAssertFalse(result.blockReasons.contains(.inputManifestBindingMissing))
    }

    func testProductionEvidenceProviderDoesNotMarkMaintainerScriptsReviewed() {
        let original = completeRootlessPlugin()
        let source = reseal(DEBInspectionEvidence(integrity: original.integrity, layout: original.layout,
            packageIdentifier: original.packageIdentifier, version: original.version, architecture: original.architecture,
            hasControlArchive: original.hasControlArchive, hasPayloadArchive: original.hasPayloadArchive,
            payloadPaths: original.payloadPaths, diagnostics: original.diagnostics, provenance: original.provenance,
            layoutEvidence: original.layoutEvidence, semanticFindings: ["maintainer-script:postinst"],
            businessType: original.businessType, components: original.components))
        let manifest = makeManifest(for: source)
        let evidence = E2ProductionEvidenceProvider().packageEvidence(manifest: manifest, analysis: analysis(for: source, manifest: manifest), source: source)
        XCTAssertEqual(evidence?.maintainerScriptsReviewed, false)
        XCTAssertFalse(evidence?.isComplete ?? true)
        XCTAssertTrue(evidence?.unsupportedFindings.contains(where: { $0.contains("postinst") }) == true)
    }

    func testProductionBinaryEvidenceKeepsMissingBICReportUnresolved() {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let evidence = E2ProductionEvidenceProvider().binaryEvidence(manifest: manifest,
            analysis: analysis(for: source, manifest: manifest), source: source)
        XCTAssertEqual(evidence?.analyzedComponentCount, 0)
        XCTAssertEqual(evidence?.unresolvedComponentCount, 1)
        XCTAssertEqual(evidence?.machOCoverage, .unavailable)
        XCTAssertEqual(evidence?.objectiveCCoverage, .unavailable)
        XCTAssertTrue(evidence?.findings.contains(where: { $0.contains("缺少或身份不匹配的 BIC 报告") }) == true)
    }

    func testBinaryEvidenceEnvelopeDigestDetectsCoverageTampering() throws {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let original = completeBinaryEvidence(for: source, manifest: manifest)
        XCTAssertTrue(original.isBound(to: jobID, manifest: manifest.evidenceDigest!,
            e1Digest: source.evidenceDigest!, source: source.provenance.sourceSHA256!))

        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(original)) as? [String: Any])
        object["machOCoverage"] = E2AnalysisCoverage.partial.rawValue
        let tamperedData = try JSONSerialization.data(withJSONObject: object)
        let tampered = try JSONDecoder().decode(E2BinaryEvidenceEnvelope.self, from: tamperedData)
        XCTAssertFalse(tampered.isBound(to: jobID, manifest: manifest.evidenceDigest!,
            e1Digest: source.evidenceDigest!, source: source.provenance.sourceSHA256!))
    }

    func testWrongInstallJobOrManifestCannotReusePackageEvidence() {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let package = completePackageEvidence(for: source, manifest: manifest, job: "other-job")
        let result = E2ConversionArchitectureService().assess(taskIdentifier: "task-2", manifest: manifest,
            analysis: analysis(for: source, manifest: manifest), source: source, environment: rootHideEnvironment(),
            binaryEvidence: completeBinaryEvidence(for: source, manifest: manifest), packageEvidence: package)
        XCTAssertEqual(result.status, .analysisRequired)
        XCTAssertTrue(result.blockReasons.contains(.evidenceDigestMismatch))
    }

    func testAnalysisFromDifferentManifestCannotBeConsumed() {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let valid = analysis(for: source, manifest: manifest)
        let forged = E1PackageAnalysisResult(batchIdentifier: valid.batchIdentifier,
            installJobIdentifier: valid.installJobIdentifier, inputManifestDigest: String(repeating: "f", count: 64),
            inputs: valid.inputs, businessType: valid.businessType, components: valid.components, diagnostics: [])
        let result = E2ConversionArchitectureService().assess(taskIdentifier: "task-manifest-mismatch", manifest: manifest,
            analysis: forged, source: source, environment: rootHideEnvironment())
        XCTAssertEqual(result.status, .blocked)
        XCTAssertTrue(result.blockReasons.contains(.inputManifestBindingMissing))
    }

    func testStalePackageReviewEvidenceCannotCompletePreflight() {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let old = Date(timeIntervalSince1970: 1_700_000_000)
        let package = completePackageEvidence(for: source, manifest: manifest, now: old)
        let result = E2ConversionArchitectureService().assess(taskIdentifier: "task-stale-package", manifest: manifest,
            analysis: analysis(for: source, manifest: manifest), source: source, environment: rootHideEnvironment(),
            binaryEvidence: completeBinaryEvidence(for: source, manifest: manifest), packageEvidence: package)
        XCTAssertEqual(result.status, .analysisRequired)
        XCTAssertTrue(result.blockReasons.contains(.evidenceExpired))
    }

    func testMissingBinaryEvidenceRequiresAnalysis() {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let result = E2ConversionArchitectureService().assess(taskIdentifier: "task-3", manifest: manifest,
            analysis: analysis(for: source, manifest: manifest), source: source, environment: rootHideEnvironment(),
            packageEvidence: completePackageEvidence(for: source, manifest: manifest))
        XCTAssertEqual(result.status, .analysisRequired)
        XCTAssertTrue(result.blockReasons.contains(.binaryEvidenceMissingOrStale))
    }

    func testUnreviewedMaintainerScriptsBlockPreflight() {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let package = E2PackageEvidenceEnvelope(installJobIdentifier: jobID, inputManifestDigest: manifest.evidenceDigest!,
            e1EvidenceDigest: source.evidenceDigest!, sourceSHA256: source.provenance.sourceSHA256!,
            validatorVersion: "e2-review/2", payloadLayout: .pureVarJB, controlMetadataReviewed: true,
            dependencySemanticsReviewed: true, maintainerScriptsReviewed: false,
            payloadPathMappingReviewed: true, filesystemMetadataReviewed: true)
        let result = E2ConversionArchitectureService().assess(taskIdentifier: "task-4", manifest: manifest,
            analysis: analysis(for: source, manifest: manifest), source: source, environment: rootHideEnvironment(),
            binaryEvidence: completeBinaryEvidence(for: source, manifest: manifest), packageEvidence: package)
        XCTAssertEqual(result.status, .analysisRequired)
        XCTAssertTrue(result.blockReasons.contains(.packageScriptsRequireReview))
    }

    func testExpiredAssessmentCannotBeReused() {
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let result = E2ConversionArchitectureService().assess(taskIdentifier: "task-5", manifest: manifest,
            analysis: analysis(for: source, manifest: manifest), source: source, environment: rootHideEnvironment(),
            binaryEvidence: completeBinaryEvidence(for: source, manifest: manifest, now: now),
            packageEvidence: completePackageEvidence(for: source, manifest: manifest, now: now), now: now)
        XCTAssertFalse(result.isFresh(now: now.addingTimeInterval(901), job: jobID, manifest: manifest.evidenceDigest!,
            e1Digest: source.evidenceDigest!, source: source.provenance.sourceSHA256!,
            environment: E2ConversionArchitectureService.environmentFingerprint(rootHideEnvironment())))
    }

    func testSQLitePersistsAndReloadsInstallJobBoundE2Evidence() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let repository = try SQLiteInstallJobRepository(databaseURL: directory.appendingPathComponent("jobs.sqlite"))
        let job = InstallJob(id: InstallJobID(jobID), operation: .importPackage)
        try await repository.insert(job)
        let source = completeRootlessPlugin()
        let manifest = makeManifest(for: source)
        let environment = rootHideEnvironment()
        let package = completePackageEvidence(for: source, manifest: manifest)
        let binary = completeBinaryEvidence(for: source, manifest: manifest)
        let e2Repository = try SQLiteE2EvidenceRepository(databaseURL: directory.appendingPathComponent("e2.sqlite"))
        let persistence = E2EvidencePersistenceService(repository: e2Repository)
        let workflow = E2PreflightWorkflow(architecture: E2ConversionArchitectureService(), persistence: persistence)
        let workflowResult = try await workflow.execute(taskIdentifier: "task-persist", manifest: manifest,
            analysis: analysis(for: source, manifest: manifest), source: source, environment: environment,
            binaryEvidence: binary, packageEvidence: package)
        XCTAssertEqual(workflowResult.assessment.status, .preflightComplete)
        let record = try XCTUnwrap(workflowResult.persistedEvidence)
        let loaded = try await persistence.loadValid(jobIdentifier: jobID, sourceSHA256: source.provenance.sourceSHA256!,
            inputManifestDigest: manifest.evidenceDigest!, e1EvidenceDigest: source.evidenceDigest!, environment: environment)
        XCTAssertEqual(loaded, record)
        let changedEnvironment = DeviceEnvironmentSnapshot(environment: .rootHide, jailbreakRoot: "/other", rootSource: "changed",
            osVersion: "test", architecture: "arm64e", evidence: [])
        let stale = try await persistence.loadValid(jobIdentifier: jobID, sourceSHA256: source.provenance.sourceSHA256!,
            inputManifestDigest: manifest.evidenceDigest!, e1EvidenceDigest: source.evidenceDigest!, environment: changedEnvironment)
        XCTAssertNil(stale)
    }

    func testUnknownOrMixedProfileIsBlocked() {
        var source = completeRootlessPlugin()
        source = reseal(DEBInspectionEvidence(integrity: source.integrity, layout: source.layout,
            packageIdentifier: source.packageIdentifier, version: source.version, architecture: source.architecture,
            hasControlArchive: true, hasPayloadArchive: true, payloadPaths: source.payloadPaths,
            provenance: source.provenance, businessType: .mixed))
        let manifest = makeManifest(for: source)
        let result = E2ConversionArchitectureService().assess(taskIdentifier: "task-7", manifest: manifest,
            analysis: analysis(for: source, manifest: manifest), source: source, environment: rootHideEnvironment())
        XCTAssertEqual(result.status, .blocked)
        XCTAssertTrue(result.blockReasons.contains(.businessProfileUnknownOrMixed))
    }

    private func completeRootlessPlugin() -> DEBInspectionEvidence {
        let provenance = DEBInspectionProvenance(sourceSHA256: String(repeating: "a", count: 64), sourceByteCount: 1024,
            sourceStandardizedPath: "/tmp/source.deb", controlSHA256: String(repeating: "1", count: 64),
            payloadArchiveSHA256: String(repeating: "2", count: 64), validator: "InjectManager.DEBIntegrityInspector", validatorVersion: "build57")
        return reseal(DEBInspectionEvidence(integrity: .complete, layout: .rootless, packageIdentifier: "com.example.plugin",
            version: "1.0", architecture: "iphoneos-arm64", hasControlArchive: true, hasPayloadArchive: true,
            payloadPaths: ["var/jb/Library/MobileSubstrate/DynamicLibraries/Test.dylib"], provenance: provenance,
            semanticFindings: ["Package 名称语法通过", "Version 字段语法通过", "Architecture 为单一二进制架构标识", "Maintainer/Description 存在"],
            businessType: .plugin, components: [.init(relativePath: "Test.dylib", kind: .dynamicLibrary, byteCount: 128,
                sha256: String(repeating: "3", count: 64))]))
    }

    private func reseal(_ value: DEBInspectionEvidence) -> DEBInspectionEvidence {
        let unsigned = DEBInspectionEvidence(integrity: value.integrity, layout: value.layout,
            packageIdentifier: value.packageIdentifier, version: value.version, architecture: value.architecture,
            hasControlArchive: value.hasControlArchive, hasPayloadArchive: value.hasPayloadArchive,
            payloadPaths: value.payloadPaths, diagnostics: value.diagnostics, provenance: value.provenance,
            layoutEvidence: value.layoutEvidence, semanticFindings: value.semanticFindings, businessType: value.businessType,
            components: value.components)
        return DEBInspectionEvidence(integrity: unsigned.integrity, layout: unsigned.layout,
            packageIdentifier: unsigned.packageIdentifier, version: unsigned.version, architecture: unsigned.architecture,
            hasControlArchive: unsigned.hasControlArchive, hasPayloadArchive: unsigned.hasPayloadArchive,
            payloadPaths: unsigned.payloadPaths, diagnostics: unsigned.diagnostics, provenance: unsigned.provenance,
            layoutEvidence: unsigned.layoutEvidence, semanticFindings: unsigned.semanticFindings,
            evidenceDigest: unsigned.calculatedEvidenceDigest, businessType: unsigned.businessType, components: unsigned.components)
    }

    private func makeManifest(for source: DEBInspectionEvidence) -> E1InputBatchManifest {
        .init(batchIdentifier: "batch-e2-build58", installJobIdentifier: jobID, suggestedTargetBundleIdentifier: nil,
            files: [.init(originalName: "source.deb", relativePath: "source.deb", kind: .deb,
                byteCount: source.provenance.sourceByteCount, sha256: source.provenance.sourceSHA256!)])
    }

    private func analysis(for source: DEBInspectionEvidence, manifest: E1InputBatchManifest) -> E1PackageAnalysisResult {
        .init(batchIdentifier: manifest.batchIdentifier, installJobIdentifier: jobID,
            inputManifestDigest: manifest.evidenceDigest,
            inputs: [.init(stagedRelativePath: "source.deb", kind: .deb, debEvidence: source, businessType: source.businessType, diagnostics: source.diagnostics)],
            businessType: source.businessType, components: source.components, diagnostics: [])
    }

    private func completePackageEvidence(for source: DEBInspectionEvidence, manifest: E1InputBatchManifest,
                                         job: String? = nil, now: Date = .now) -> E2PackageEvidenceEnvelope {
        .init(installJobIdentifier: job ?? jobID, inputManifestDigest: manifest.evidenceDigest!, e1EvidenceDigest: source.evidenceDigest!,
            sourceSHA256: source.provenance.sourceSHA256!, validatorVersion: "e2-package-review/2", payloadLayout: .pureVarJB,
            controlMetadataReviewed: true, dependencySemanticsReviewed: true, maintainerScriptsReviewed: true,
            payloadPathMappingReviewed: true, filesystemMetadataReviewed: true, assessedAt: now)
    }

    private func completeBinaryEvidence(for source: DEBInspectionEvidence, manifest: E1InputBatchManifest,
                                        now: Date = .now) -> E2BinaryEvidenceEnvelope {
        .init(installJobIdentifier: jobID, inputManifestDigest: manifest.evidenceDigest!, e1EvidenceDigest: source.evidenceDigest!,
            sourceSHA256: source.provenance.sourceSHA256!, analyzerVersion: "binary-core-test/2", analyzerSchemaVersion: 2,
            evidenceDigest: String(repeating: "d", count: 64), machOCoverage: .completeForDeclaredRequirements,
            objectiveCCoverage: .completeForDeclaredRequirements, analyzedComponentCount: 1,
            unresolvedComponentCount: 0, generatedAt: now)
    }

    private func rootHideEnvironment() -> DeviceEnvironmentSnapshot {
        .init(environment: .rootHide, jailbreakRoot: "/jb", rootSource: "test", osVersion: "test", architecture: "arm64e",
            evidence: [
                .init(identifier: "roothide.marker", observedValue: "present", source: "/jb/basebin/.version-roothide", strength: .decisive),
                .init(identifier: "roothide.dpkg", observedValue: "present", source: "/jb/var/lib/dpkg/status", strength: .supporting)
            ])
    }
}
