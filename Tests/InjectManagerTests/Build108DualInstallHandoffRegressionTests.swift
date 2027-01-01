import XCTest
@testable import InjectManager

final class Build108DualInstallHandoffRegressionTests: XCTestCase {
    private func makeRepository(_ root: URL) throws -> SQLiteInstallJobRepository {
        try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("install-jobs.sqlite3"))
    }

    private func classifiedJob(_ repository: SQLiteInstallJobRepository, operation: InstallJobOperation = .install) async throws -> InstallJob {
        let job = InstallJob(operation: operation)
        try await repository.insert(job)
        var current = try InstallJobReducer.reduce(job, event: .inputIdentified)
        try await repository.update(current, expectedRevision: 0)
        current = try InstallJobReducer.reduce(current, event: .packageClassified)
        try await repository.update(current, expectedRevision: 1)
        return current
    }

    func testGreenPathHandoffPersistsRouteAnalysisAndPlanAcrossRestart() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let firstRepository = try makeRepository(root)
        let job = try await classifiedJob(firstRepository)
        let first = InstallJobOrchestrator(repository: firstRepository)

        _ = try await first.applyPreparationEventIfNeeded(.routeSelected, to: job.id)
        _ = try await first.applyPreparationEventIfNeeded(.analysisPrepared, to: job.id)
        let planned = try await first.applyPreparationEventIfNeeded(.installationPlanned, to: job.id)
        XCTAssertEqual(planned.state, .installationPlanned)
        XCTAssertEqual(planned.revision, 5)

        let restarted = InstallJobOrchestrator(repository: try makeRepository(root))
        let restoredValue = try await restarted.find(job.id)
        let restored = try XCTUnwrap(restoredValue)
        XCTAssertEqual(restored.state, .installationPlanned)
        XCTAssertEqual(restored.revision, planned.revision)
    }

    func testProductionPathHandoffPersistsAwaitingDecisionWithoutClaimingInstallPlan() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try makeRepository(root)
        let job = try await classifiedJob(repository)
        let orchestrator = InstallJobOrchestrator(repository: repository)

        _ = try await orchestrator.applyPreparationEventIfNeeded(.routeSelected, to: job.id)
        let waiting = try await orchestrator.applyPreparationEventIfNeeded(.awaitUserDecision, to: job.id)
        XCTAssertEqual(waiting.state, .awaitingUserDecision)

        let restarted = InstallJobOrchestrator(repository: try makeRepository(root))
        let restoredValue = try await restarted.find(job.id)
        let restored = try XCTUnwrap(restoredValue)
        XCTAssertEqual(restored.state, .awaitingUserDecision)
        XCTAssertNotEqual(restored.state, .installationPlanned)
    }

    func testReplayingGreenPreparationEventsDoesNotIncrementRevisionOrRegressState() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try makeRepository(root)
        let job = try await classifiedJob(repository)
        let orchestrator = InstallJobOrchestrator(repository: repository)

        _ = try await orchestrator.applyPreparationEventIfNeeded(.routeSelected, to: job.id)
        _ = try await orchestrator.applyPreparationEventIfNeeded(.analysisPrepared, to: job.id)
        let planned = try await orchestrator.applyPreparationEventIfNeeded(.installationPlanned, to: job.id)
        let revision = planned.revision

        let replayedRoute = try await orchestrator.applyPreparationEventIfNeeded(.routeSelected, to: job.id)
        let replayedAnalysis = try await orchestrator.applyPreparationEventIfNeeded(.analysisPrepared, to: job.id)
        let replayedPlan = try await orchestrator.applyPreparationEventIfNeeded(.installationPlanned, to: job.id)
        let replayedProduction = try await orchestrator.applyPreparationEventIfNeeded(.awaitUserDecision, to: job.id)
        XCTAssertEqual(replayedRoute.state, .installationPlanned)
        XCTAssertEqual(replayedAnalysis.state, .installationPlanned)
        XCTAssertEqual(replayedPlan.revision, revision)
        XCTAssertEqual(replayedProduction.state, .installationPlanned)
        XCTAssertEqual(replayedProduction.revision, revision)
    }

    func testPreparationHandoffCannotSkipE1Classification() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try makeRepository(root)
        let job = InstallJob(operation: .install)
        try await repository.insert(job)
        let orchestrator = InstallJobOrchestrator(repository: repository)
        do {
            _ = try await orchestrator.applyPreparationEventIfNeeded(.routeSelected, to: job.id)
            XCTFail("Route selection must not skip E1 input identification and classification")
        } catch is InstallJobTransitionError {
            // Expected: the reducer remains the authority for legal state transitions.
        }
        let unchanged = try await orchestrator.find(job.id)
        XCTAssertEqual(unchanged?.state, .accepted)
        XCTAssertEqual(unchanged?.revision, 0)
    }
}
