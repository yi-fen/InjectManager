import XCTest
@testable import InjectManager

/// Deterministic process-death simulation: every test closes/reopens the SQLite repositories
/// between the injected failure and recovery. No real dpkg or filesystem deployment is invoked.
final class Build129InstallationSagaFaultInjectionTests: XCTestCase {
    func testDPKGCrashAfterDispatchBeforeE8CommitRecoversWithoutReplayingInstall() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build129-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let jobsURL = root.appendingPathComponent("jobs.sqlite3")
        let inventoryURL = root.appendingPathComponent("inventory.sqlite3")
        let package = InventoryDPKGPackage(packageIdentifier: "org.example.saga", displayName: "Saga",
            version: "2.0", architecture: "iphoneos-arm64", status: "install ok installed",
            currentState: .installed, packageDatabaseRoot: "/var/lib/dpkg")
        let scanner = Build129FaultingDPKGScanner(package: package)
        let manager = Build129ObservedDPKGManager()

        // Durable intent is the pre-dispatch boundary. Simulate process death after dpkg may
        // have completed but before E8's first authoritative snapshot is available.
        let firstJobs = try SQLiteInstallJobRepository(databaseURL: jobsURL)
        let firstOrchestrator = InstallJobOrchestrator(repository: firstJobs)
        let job = try await firstOrchestrator.create(operation: .install)
        let intent = DPKGExecutionIntent(jobID: job.id, operation: .install,
            packageIdentifier: "org.example.saga", requestedVersion: "2.0",
            architecture: "iphoneos-arm64", debSHA256: String(repeating: "a", count: 64), phase: .executing)
        try await firstOrchestrator.saveDPKGIntent(intent)

        let firstInventory = try makeInventory(url: inventoryURL, scanner: scanner)
        let firstRecovery = DPKGCrashRecoveryCoordinator(jobs: firstOrchestrator, manager: manager, inventory: firstInventory)
        let firstReports = try await firstRecovery.recoverAtStartup()
        XCTAssertEqual(firstReports.first?.outcome, .indeterminate, "Incomplete E8 evidence must not commit the InstallJob")
        let firstJobState = try await firstOrchestrator.find(job.id)?.state
        let firstInstallCalls = await manager.installCallCount
        XCTAssertEqual(firstJobState, .needsReconciliation)
        XCTAssertEqual(firstInstallCalls, 0, "Recovery must never replay dpkg install")

        // New repository/coordinator instances model a fresh process. Scanner now supplies a
        // complete E8 snapshot; the already installed exact package can be reconciled.
        await scanner.allowAuthoritativeSnapshot()
        let secondJobs = try SQLiteInstallJobRepository(databaseURL: jobsURL)
        let secondOrchestrator = InstallJobOrchestrator(repository: secondJobs)
        let secondInventory = try makeInventory(url: inventoryURL, scanner: scanner)
        let secondRecovery = DPKGCrashRecoveryCoordinator(jobs: secondOrchestrator, manager: manager, inventory: secondInventory)
        let secondReports = try await secondRecovery.recoverAtStartup()
        XCTAssertEqual(secondReports.first?.outcome, .committed)
        let secondJobState = try await secondOrchestrator.find(job.id)?.state
        let secondIntentPhase = try await secondOrchestrator.dpkgIntent(jobID: job.id)?.phase
        let installCallsAfterRecovery = await manager.installCallCount
        let queryCallsAfterRecovery = await manager.queryCallCount
        XCTAssertEqual(secondJobState, .completed)
        XCTAssertEqual(secondIntentPhase, .committed)
        XCTAssertEqual(installCallsAfterRecovery, 0)
        XCTAssertEqual(queryCallsAfterRecovery, 2)

        // A further restart is a no-op: terminal intent is not recovered or executed again.
        let thirdJobs = try SQLiteInstallJobRepository(databaseURL: jobsURL)
        let thirdOrchestrator = InstallJobOrchestrator(repository: thirdJobs)
        let thirdInventory = try makeInventory(url: inventoryURL, scanner: scanner)
        let thirdRecovery = DPKGCrashRecoveryCoordinator(jobs: thirdOrchestrator, manager: manager, inventory: thirdInventory)
        let thirdReports = try await thirdRecovery.recoverAtStartup()
        let installCallsAfterNoop = await manager.installCallCount
        let queryCallsAfterNoop = await manager.queryCallCount
        XCTAssertTrue(thirdReports.isEmpty)
        XCTAssertEqual(installCallsAfterNoop, 0)
        XCTAssertEqual(queryCallsAfterNoop, 2)
    }

    func testE8CommitSurvivesE9RefreshFailureAndRefreshCanRetry() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build129-E9-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let callback = Build129FailOnceE9Refresh()
        let service = InventoryManagementService(repository: repository,
            applicationScanner: Build129EmptyApplicationScanner(), pluginScanner: Build129EmptyPluginScanner(),
            dpkgPackageScanner: Build129EmptyDPKGScanner(), environmentDetector: Build129EnvironmentDetector(),
            afterCommittedSnapshot: { try await callback.refresh() })

        let first = try await service.scanInventory()
        XCTAssertTrue(first.isAuthoritative)
        XCTAssertTrue(first.isComplete)
        XCTAssertTrue(first.warnings.contains { $0.contains("E9") }, "E9 failure must not roll back E8 and must be visible")
        let committedCompleteness = try await repository.inventorySnapshotCompleteness()
        XCTAssertEqual(committedCompleteness, InventorySnapshotCompleteness(isAuthoritative: true, isComplete: true))

        let second = try await service.scanInventory()
        XCTAssertTrue(second.isAuthoritative)
        XCTAssertTrue(second.isComplete)
        let refreshCalls = await callback.callCount
        XCTAssertEqual(refreshCalls, 2, "A later complete E8 commit must retry the E9 refresh hook")
    }

    func testManagedE6RollbackCheckpointSurvivesJournalReopenAndResumesIdempotently() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build129-E6-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let firstJournal = PropertyListE6LifecycleJournalStore(root: root)
        let oldHash = String(repeating: "a", count: 64)
        let newHash = String(repeating: "b", count: 64)
        let receipt = E6DeploymentReceipt(transactionID: "build129-e6-transaction", completedOperationCount: 2, artifacts: [
            .init(destinationPath: "/tmp/build129-a.dylib", backupPath: "/tmp/build129-a.backup", previousSHA256: oldHash, installedSHA256: newHash),
            .init(destinationPath: "/tmp/build129-b.dylib", backupPath: "/tmp/build129-b.backup", previousSHA256: oldHash, installedSHA256: newHash)
        ])
        let checkpoints = receipt.artifacts.enumerated().map { index, artifact in
            E6FileOperationCheckpoint(index: index,
                operation: E6FileOperation(absoluteVerifiedDestination: artifact.destinationPath,
                    artifactReference: "installed-receipt:build129-e6-transaction:\(index)",
                    expectedSHA256: newHash, operationKind: .replaceExisting, expectedCurrentSHA256: newHash),
                state: index == 1 ? .completed : .needsReconciliation,
                backupPath: artifact.backupPath, previousSHA256: artifact.previousSHA256)
        }
        let entry = E6LifecycleJournalEntry(journalID: "build129-e6-restart", packageIdentifier: "im.managed.build129",
            operation: .uninstall, state: .rollbackRequired, deploymentReceipt: receipt, fileCheckpoints: checkpoints)
        try await firstJournal.save(entry)

        // New journal instance represents a new process after a crash.
        let reopenedJournal = PropertyListE6LifecycleJournalStore(root: root)
        let writer = Build129PendingOnlyRollbackWriter()
        let lifecycle = E6ManagedPackageLifecycleService(deployment: E6PackageDeploymentService(writer: writer), journal: reopenedJournal)
        try await lifecycle.resumeUninstallRollback(journalID: entry.journalID, packageIdentifier: entry.packageIdentifier)

        let recovered = try await reopenedJournal.load(journalID: entry.journalID)
        XCTAssertEqual(recovered?.state, .inventoryCommitPending)
        XCTAssertTrue(recovered?.fileCheckpoints?.allSatisfy { $0.state == .completed } == true)
        let rolledBack = await writer.rolledBackDestinationPaths
        XCTAssertEqual(rolledBack, ["/tmp/build129-b.dylib", "/tmp/build129-a.dylib"], "Rollback is replayed in reverse receipt order and must remain idempotent for already completed checkpoints")
    }

    func testInstallJobReducerRejectsDuplicateTerminalCompletionAfterRecovery() throws {
        var job = InstallJob(id: InstallJobID("build129-terminal"), operation: .install)
        job = try InstallJobReducer.reduce(job, event: .reconciliationRequired(code: "injected-crash"))
        job = try InstallJobReducer.reduce(job, event: .reconciliationConfirmedCommitted)
        XCTAssertEqual(job.state, .completed)
        XCTAssertThrowsError(try InstallJobReducer.reduce(job, event: .completed),
            "A second completion transition must not be accepted as a new commit")
    }

    private func makeInventory(url: URL, scanner: Build129FaultingDPKGScanner) throws -> InventoryManagementService {
        let repository = try SQLiteInventoryRepository(databaseURL: url)
        return InventoryManagementService(repository: repository,
            applicationScanner: Build129EmptyApplicationScanner(), pluginScanner: Build129EmptyPluginScanner(),
            dpkgPackageScanner: scanner, environmentDetector: Build129EnvironmentDetector())
    }
}

private actor Build129ObservedDPKGManager: E6DPKGPackageManagerPort {
    private(set) var installCallCount = 0
    private(set) var queryCallCount = 0
    func install(_ request: E6DPKGInstallRequest) async throws -> E6DPKGInstallResult {
        installCallCount += 1
        return .init(state: .installed, packageIdentifier: request.packageIdentifier,
            requestedVersion: request.version, installedVersion: request.version, diagnostic: "injected install")
    }
    func query(packageIdentifier: String) async throws -> E6DPKGInstallResult {
        queryCallCount += 1
        return .init(state: .installed, packageIdentifier: packageIdentifier,
            requestedVersion: "2.0", installedVersion: "2.0", diagnostic: "observed after simulated crash")
    }
    func remove(packageIdentifier: String, purge: Bool) async throws -> E6DPKGInstallResult {
        .init(state: .notInstalled, packageIdentifier: packageIdentifier, requestedVersion: "",
            installedVersion: nil, diagnostic: "not used")
    }
}

private actor Build129FaultingDPKGScanner: DPKGPackageInventoryScanning {
    private let package: InventoryDPKGPackage
    private var authoritative = false
    init(package: InventoryDPKGPackage) { self.package = package }
    func allowAuthoritativeSnapshot() { authoritative = true }
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> DPKGPackageInventoryScan {
        .init(packages: [package], metadata: .init(source: "build129-fault-injection",
            isAuthoritative: authoritative, isComplete: authoritative))
    }
}

private struct Build129EmptyApplicationScanner: ApplicationInventoryScanning {
    func scan() async throws -> ApplicationInventoryScan {
        .init(applications: [], metadata: .init(source: "build129-empty-apps", isAuthoritative: true, isComplete: true))
    }
}
private struct Build129EmptyPluginScanner: PluginInventoryScanning {
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> PluginInventoryScan {
        .init(plugins: [], metadata: .init(source: "build129-empty-plugins", isAuthoritative: true, isComplete: true))
    }
}
private struct Build129EmptyDPKGScanner: DPKGPackageInventoryScanning {
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> DPKGPackageInventoryScan {
        .init(packages: [], metadata: .init(source: "build129-empty-dpkg", isAuthoritative: true, isComplete: true))
    }
}
private struct Build129EnvironmentDetector: DeviceEnvironmentDetecting {
    func detect() async -> DeviceEnvironmentSnapshot {
        .init(environment: .rootless, jailbreakRoot: "/", osVersion: "18.0", architecture: "arm64", evidence: [])
    }
}
private actor Build129FailOnceE9Refresh {
    private(set) var callCount = 0
    func refresh() throws {
        callCount += 1
        if callCount == 1 { throw Build129InjectedFailure.e9Refresh }
    }
}
private enum Build129InjectedFailure: Error { case e9Refresh }

private final class Build129RollbackRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String] = []
    func append(_ path: String) { lock.lock(); values.append(path); lock.unlock() }
    var snapshot: [String] { lock.lock(); defer { lock.unlock() }; return values }
}
private struct Build129PendingOnlyRollbackWriter: E6SystemWritePort, E6DeploymentRollbackPort,
    E6IncrementalDeploymentRollbackPort, Sendable {
    private let recorder = Build129RollbackRecorder()
    var rolledBackDestinationPaths: [String] { recorder.snapshot }
    func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        throw SystemWriteAdapterError.unavailable("Rollback-only fault-injection writer")
    }
    func rollback(_ receipt: E6DeploymentReceipt) throws { }
    func rollback(_ receipt: E6DeploymentReceipt,
        onProgress: @escaping @Sendable (E6RollbackProgress) async throws -> Void) async throws {
        for (index, artifact) in receipt.artifacts.enumerated().reversed() {
            recorder.append(artifact.destinationPath)
            try await onProgress(.init(index: index, state: .started, artifact: artifact))
            try await onProgress(.init(index: index, state: .completed, artifact: artifact))
        }
    }
}
