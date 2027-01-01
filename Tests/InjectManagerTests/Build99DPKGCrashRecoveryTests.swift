import XCTest
@testable import InjectManager

final class Build99DPKGCrashRecoveryTests: XCTestCase {
    func testDPKGExecutionIntentPersistsAcrossRepositoryRestart() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let database = root.appendingPathComponent("install-jobs.sqlite3")
        let first = try SQLiteInstallJobRepository(databaseURL: database)
        let job = InstallJob(operation: .update)
        try await first.insert(job)
        var intent = DPKGExecutionIntent(jobID: job.id, operation: .update,
            packageIdentifier: "org.example.package", requestedVersion: "2.0",
            previousVersion: "1.0", architecture: "iphoneos-arm64",
            debSHA256: String(repeating: "a", count: 64), phase: .executing)
        try await first.saveDPKGIntent(intent)
        intent.phase = .commandReturned
        intent.updatedAt = Date(timeIntervalSince1970: 1234)
        intent.lastDiagnostic = "dpkg returned"
        try await first.updateDPKGIntent(intent)

        let second = try SQLiteInstallJobRepository(databaseURL: database)
        let restored = try await second.dpkgIntent(jobID: job.id)
        XCTAssertEqual(restored?.jobID, job.id)
        XCTAssertEqual(restored?.operation, .update)
        XCTAssertEqual(restored?.packageIdentifier, "org.example.package")
        XCTAssertEqual(restored?.requestedVersion, "2.0")
        XCTAssertEqual(restored?.previousVersion, "1.0")
        XCTAssertEqual(restored?.architecture, "iphoneos-arm64")
        XCTAssertEqual(restored?.debSHA256, String(repeating: "a", count: 64))
        XCTAssertEqual(restored?.phase, .commandReturned)
        XCTAssertEqual(restored?.lastDiagnostic, "dpkg returned")
        let pending = try await second.recoverableDPKGIntents()
        XCTAssertEqual(pending.map(\.jobID), [job.id])
    }

    func testTerminalDPKGIntentIsNotReturnedForRecovery() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let job = InstallJob(operation: .uninstall)
        try await repository.insert(job)
        var intent = DPKGExecutionIntent(jobID: job.id, operation: .uninstall,
            packageIdentifier: "org.example.package", previousVersion: "1.0", phase: .executing)
        try await repository.saveDPKGIntent(intent)
        intent.phase = .rolledBack
        try await repository.updateDPKGIntent(intent)
        let pending = try await repository.recoverableDPKGIntents()
        XCTAssertTrue(pending.isEmpty)
    }
    func testFourDPKGOperationsUseDistinctCommitAndRollbackProofs() {
        let job = InstallJobID("job-build99")
        func observed(_ state: E6DPKGInstallState, _ version: String? = nil) -> E6DPKGInstallResult {
            .init(state: state, packageIdentifier: "org.example.package", requestedVersion: "2.0", installedVersion: version, diagnostic: "fixture")
        }
        let install = DPKGExecutionIntent(jobID: job, operation: .install, packageIdentifier: "org.example.package", requestedVersion: "2.0")
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: install, observed: observed(.installed, "2.0")), .committed)
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: install, observed: observed(.notInstalled)), .rolledBack)

        let update = DPKGExecutionIntent(jobID: job, operation: .update, packageIdentifier: "org.example.package", requestedVersion: "2.0", previousVersion: "1.0")
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: update, observed: observed(.installed, "2.0")), .committed)
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: update, observed: observed(.installed, "1.0")), .rolledBack)

        let reinstall = DPKGExecutionIntent(jobID: job, operation: .reinstall, packageIdentifier: "org.example.package", requestedVersion: "2.0", previousVersion: "2.0")
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: reinstall, observed: observed(.installed, "2.0")), .committed)

        let uninstall = DPKGExecutionIntent(jobID: job, operation: .uninstall, packageIdentifier: "org.example.package", previousVersion: "2.0")
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: uninstall, observed: observed(.notInstalled)), .committed)
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: uninstall, observed: observed(.installed, "2.0")), .rolledBack)
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: uninstall, observed: observed(.pendingReconciliation, "2.0")), .indeterminate("卸载操作未能证明包已移除或原版本保持不变。"))
    }

    func testStartupCoordinatorClosesPreparedIntentWithoutReplayingDPKG() async throws {
        let rootURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: rootURL) }
        let composition = try ApplicationCompositionRoot(databaseURL: rootURL.appendingPathComponent("primary.sqlite3"))
        let job = try await composition.installJobs.create(operation: .install)
        let intent = DPKGExecutionIntent(jobID: job.id, operation: .install,
            packageIdentifier: "org.example.package", requestedVersion: "2.0", phase: .prepared)
        try await composition.installJobs.saveDPKGIntent(intent)
        let reports = try await composition.dpkgCrashRecoveryCoordinator.recoverAtStartup()
        XCTAssertEqual(reports.first?.outcome, .rolledBack)
        let restored = try await composition.installJobs.find(job.id)
        XCTAssertEqual(restored?.state, .failedRolledBack)
    }

    func testDPKGStatusParserDistinguishesInstalledRemovedAndTransitionalStates() {
        let package = "org.example.package"
        XCTAssertEqual(DPKGQueryStatusParser.parseSuccessfulOutput("ii \t2.0", packageIdentifier: package).state, .installed)
        XCTAssertEqual(DPKGQueryStatusParser.parseSuccessfulOutput("rc \t1.0", packageIdentifier: package).state, .notInstalled)
        XCTAssertEqual(DPKGQueryStatusParser.parseSuccessfulOutput("un \t", packageIdentifier: package).state, .pendingReconciliation)
        for abbreviation in ["iU ", "iF ", "iH ", "it ", "iW ", "iHR"] {
            XCTAssertEqual(DPKGQueryStatusParser.parseSuccessfulOutput(abbreviation + "\t1.0", packageIdentifier: package).state, .pendingReconciliation, abbreviation)
        }
        XCTAssertEqual(DPKGQueryStatusParser.parseNoRecordExit(status: 1, output: "dpkg-query: no packages found matching org.example.package", packageIdentifier: package).state, .notInstalled)
        XCTAssertEqual(DPKGQueryStatusParser.parseNoRecordExit(status: 2, output: "database read failure", packageIdentifier: package).state, .pendingReconciliation)
    }

    func testDPKGIntentCarriesSealedE1AndE7DecisionIntoCrashRecovery() {
        let source = String(repeating: "b", count: 64)
        let decision = DEBRoutingDecision(jobIdentifier: "job-build128", sourceSHA256: source,
            businessType: .plugin, integrity: .complete, packageLayout: .rootless,
            deviceEnvironment: .rootless, action: .installOriginalWithDPKG,
            installationOwner: .dpkgPackage, reason: .completeAndEnvironmentCompatible,
            sourceE1BatchIdentifier: "batch-build128", sourceE1AnalysisDigest: String(repeating: "e", count: 64),
            sourceE7ProfileCapturedAt: Date(timeIntervalSince1970: 123),
            sourceE7DeploymentPreflight: .candidate, sourceE7AnalysisGate: .allowed)
        let intent = DPKGExecutionIntent(jobID: InstallJobID("job-build128"), operation: .install,
            packageIdentifier: "org.example.package", requestedVersion: "2.0", debSHA256: source,
            routingDecision: decision)
        XCTAssertEqual(intent.routingDecisionDigest, decision.evidenceDigest)
        XCTAssertEqual(intent.sourceBusinessType, .plugin)
        XCTAssertEqual(intent.sourceIntegrity, .complete)
        XCTAssertEqual(intent.sourceLayout, .rootless)
        XCTAssertEqual(intent.e7Environment, .rootless)
        XCTAssertEqual(intent.e7Action, .installOriginalWithDPKG)
        XCTAssertEqual(intent.e7InstallationOwner, .dpkgPackage)
        XCTAssertEqual(intent.e1SourceSHA256, source)
        XCTAssertEqual(intent.e1BatchIdentifier, "batch-build128")
        XCTAssertEqual(intent.e1AnalysisDigest, String(repeating: "e", count: 64))
        XCTAssertEqual(intent.e7ProfileCapturedAt, Date(timeIntervalSince1970: 123))
        XCTAssertEqual(intent.e7DeploymentPreflight, .candidate)
        XCTAssertEqual(intent.e7AnalysisGate, .allowed)
        let observed = E6DPKGInstallResult(state: .installed, packageIdentifier: "org.example.package",
            requestedVersion: "2.0", installedVersion: "2.0", diagnostic: "fixture")
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: intent, observed: observed), .committed)
    }

    func testDPKGRecoveryRejectsInconsistentPersistedE1E7Seal() {
        let source = String(repeating: "c", count: 64)
        let decision = DEBRoutingDecision(jobIdentifier: "job-build128-invalid", sourceSHA256: source,
            businessType: .software, integrity: .complete, packageLayout: .rootless,
            deviceEnvironment: .rootless, action: .installOriginalWithDPKG,
            installationOwner: .dpkgPackage, reason: .completeAndEnvironmentCompatible)
        let intent = DPKGExecutionIntent(jobID: InstallJobID("job-build128-invalid"), operation: .install,
            packageIdentifier: "org.example.package", requestedVersion: "2.0",
            debSHA256: String(repeating: "d", count: 64), routingDecision: decision)
        let observed = E6DPKGInstallResult(state: .installed, packageIdentifier: "org.example.package",
            requestedVersion: "2.0", installedVersion: "2.0", diagnostic: "fixture")
        guard case .indeterminate = DPKGRecoveryClassifier.classify(intent: intent, observed: observed) else {
            return XCTFail("E1 source digest mismatch must remain indeterminate")
        }
    }

    func testConvertedDEBRecoveryBindsTheActualExecutionArtifactNotOriginalSource() {
        let original = String(repeating: "a", count: 64)
        let converted = String(repeating: "f", count: 64)
        let decision = DEBRoutingDecision(jobIdentifier: "job-build128-converted", sourceSHA256: original,
            executionArtifactSHA256: converted, businessType: .plugin, integrity: .complete,
            packageLayout: .rootless, deviceEnvironment: .rootless,
            action: .installConvertedDEBWithDPKG, installationOwner: .dpkgPackage,
            reason: .convertedArtifactValidated, sourceE1BatchIdentifier: "batch-converted",
            sourceE1AnalysisDigest: String(repeating: "e", count: 64),
            sourceE7ProfileCapturedAt: Date(timeIntervalSince1970: 456),
            sourceE7DeploymentPreflight: .candidate, sourceE7AnalysisGate: .allowed)
        let intent = DPKGExecutionIntent(jobID: InstallJobID("job-build128-converted"), operation: .install,
            packageIdentifier: "org.example.package", requestedVersion: "2.0", debSHA256: converted,
            routingDecision: decision)
        XCTAssertEqual(intent.e1SourceSHA256, original)
        XCTAssertEqual(intent.executionArtifactSHA256, converted)
        let observed = E6DPKGInstallResult(state: .installed, packageIdentifier: "org.example.package",
            requestedVersion: "2.0", installedVersion: "2.0", diagnostic: "fixture")
        XCTAssertEqual(DPKGRecoveryClassifier.classify(intent: intent, observed: observed), .committed)
    }

}
