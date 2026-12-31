import Foundation

/// One Application orchestration center. Domain reducer decides transitions; this type persists them.
public actor InstallJobOrchestrator {
    private let repository: any InstallJobRepository
    public init(repository: any InstallJobRepository) { self.repository = repository }

    public func create(operation: InstallJobOperation) async throws -> InstallJob {
        let job = InstallJob(operation: operation)
        try await repository.insert(job)
        return job
    }

    public func apply(_ event: InstallJobEvent, to id: InstallJobID) async throws -> InstallJob {
        guard let current = try await repository.find(id: id) else { throw OrchestrationError.jobNotFound(id) }
        let next = try InstallJobReducer.reduce(current, event: event)
        try await repository.update(next, expectedRevision: current.revision)
        return next
    }

    /// Persists Managed preparation hand-off events without replaying an already completed
    /// transition. This makes Green/Production preparation resumable after a caller restart
    /// while still rejecting attempts to skip the E1 classification stage.
    public func applyPreparationEventIfNeeded(_ event: InstallJobEvent, to id: InstallJobID) async throws -> InstallJob {
        guard let current = try await repository.find(id: id) else { throw OrchestrationError.jobNotFound(id) }
        let satisfiedStates: Set<InstallJobState>
        switch event {
        case .routeSelected:
            satisfiedStates = [.routeSelected, .awaitingUserDecision, .analysisPrepared, .installationPlanned, .executing, .verifying, .inventoryCommitting, .configurationDeploying, .completed]
        case .analysisPrepared:
            satisfiedStates = [.analysisPrepared, .installationPlanned, .executing, .verifying, .inventoryCommitting, .configurationDeploying, .completed]
        case .installationPlanned:
            satisfiedStates = [.installationPlanned, .executing, .verifying, .inventoryCommitting, .configurationDeploying, .completed]
        case .awaitUserDecision:
            satisfiedStates = [.awaitingUserDecision, .analysisPrepared, .installationPlanned, .executing, .verifying, .inventoryCommitting, .configurationDeploying, .completed]
        default:
            throw InstallJobPreparationError.unsupportedEvent
        }
        if satisfiedStates.contains(current.state) { return current }
        return try await apply(event, to: id)
    }

    public func recoverableJobs() async throws -> [InstallJob] { try await repository.unfinishedJobs() }
    public func saveDPKGIntent(_ intent: DPKGExecutionIntent) async throws { try await repository.saveDPKGIntent(intent) }
    public func updateDPKGIntent(_ intent: DPKGExecutionIntent) async throws { try await repository.updateDPKGIntent(intent) }
    public func dpkgIntent(jobID: InstallJobID) async throws -> DPKGExecutionIntent? { try await repository.dpkgIntent(jobID: jobID) }
    public func recoverableDPKGIntents() async throws -> [DPKGExecutionIntent] { try await repository.recoverableDPKGIntents() }
    public func recentJobs(limit: Int = 100) async throws -> [InstallJob] { try await repository.recentJobs(limit: max(1, min(limit, 500))) }
    public func find(_ id: InstallJobID) async throws -> InstallJob? { try await repository.find(id: id) }
}
public enum OrchestrationError: Error { case jobNotFound(InstallJobID) }

public enum InstallJobPreparationError: Error { case unsupportedEvent }
