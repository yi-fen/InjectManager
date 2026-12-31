import Foundation

/// Routes invalidations to the owning consumer's durable state and actual recovery use case.
/// Shared events are acknowledged only after a consumer-owned use case reports `.completed`.
public struct BusinessDataInvalidationCoordinator: Sendable {
    private let lifecycle: any SharedBusinessDataLifecycleManaging
    private let e3: any BusinessAnalysisFreshnessManaging
    private let e4: any BusinessAnalysisFreshnessManaging
    private let e5: any GeneratedPlistFreshnessManaging
    private let remainingConsumers: [BusinessDataDomain: any BusinessDataInvalidationRecording]
    private let versionVerifier: BusinessDataDependencyVersionVerifier
    private let recoveryExecutor: any BusinessDataRecoveryExecuting
    private let recoveryOutcomeRecorders: [BusinessDataDomain: any BusinessDataRecoveryOutcomeRecording]

    public init(lifecycle: any SharedBusinessDataLifecycleManaging,
                e3: any BusinessAnalysisFreshnessManaging,
                e4: any BusinessAnalysisFreshnessManaging,
                e5: any GeneratedPlistFreshnessManaging,
                remainingConsumers: [BusinessDataDomain: any BusinessDataInvalidationRecording] = [:],
                versionVerifier: BusinessDataDependencyVersionVerifier,
                recoveryExecutor: any BusinessDataRecoveryExecuting,
                recoveryOutcomeRecorders: [BusinessDataDomain: any BusinessDataRecoveryOutcomeRecording] = [:]) {
        self.lifecycle = lifecycle; self.e3 = e3; self.e4 = e4; self.e5 = e5
        self.remainingConsumers = remainingConsumers; self.versionVerifier = versionVerifier
        self.recoveryExecutor = recoveryExecutor; self.recoveryOutcomeRecorders = recoveryOutcomeRecorders
    }

    @discardableResult
    public func processPending(limitPerConsumer: Int = 500) async throws -> Int {
        var completed = 0
        for consumer in BusinessDataDomain.allCases {
            let events = try await lifecycle.pendingInvalidations(for: consumer, limit: limitPerConsumer)
            for event in events {
                let (verification, records) = try await versionVerifier.snapshot(for: event)
                if verification.state == .integrityFailure { throw SharedBusinessDataError.integrityFailure }
                switch consumer {
                case .e3PluginAnalysis: try await e3.markAllStale(reason: event.reason, sourceEventID: event.id)
                case .e4ApplicationAnalysis: try await e4.markAllStale(reason: event.reason, sourceEventID: event.id)
                case .e5CompatibilityConfiguration: try await e5.markAllStale(reason: event.reason, sourceEventID: event.id)
                default:
                    guard let recorder = remainingConsumers[consumer] else { continue }
                    if let verifying = recorder as? any BusinessDataDependencyVerificationRecording {
                        try await verifying.record(event, verification: verification)
                    } else { try await recorder.record(event) }
                }
                let sourceReference = BusinessDataDependencyReference(owner: event.sourceOwner,
                    kind: event.sourceKind, entityID: event.sourceEntityID)
                let sourceBindings = try records.compactMap { try BusinessDataDependencyBinding(reference: sourceReference, record: $0) }
                let context = BusinessDataRecoveryContext(event: event, verification: verification,
                    observedRecords: records, dependencySnapshots: sourceBindings)
                let outcome = try await recoveryExecutor.execute(context)
                if let stateRecorder = remainingConsumers[consumer] as? any BusinessDataRecoveryOutcomeRecording {
                    try await stateRecorder.recordRecoveryOutcome(eventID: event.id, outcome: outcome)
                }
                if let recorder = recoveryOutcomeRecorders[consumer] {
                    try await recorder.recordRecoveryOutcome(eventID: event.id, outcome: outcome)
                }
                // Domains with a durable blocked-outcome recorder (currently E3/E4/E5)
                // have accepted the terminal state for this generation. Do not replay the
                // same freshness event on every launch; future source revisions create a
                // new event. Consumers such as E9 intentionally remain unacknowledged while
                // they are waiting for a missing prerequisite snapshot.
                let hasDurableBlockedOutcomeRecorder = outcome == .blocked && recoveryOutcomeRecorders[consumer] != nil
                guard outcome == .completed || hasDurableBlockedOutcomeRecorder else { continue }
                try await lifecycle.acknowledgeInvalidation(id: event.id, consumer: consumer)
                completed += 1
            }
        }
        return completed
    }

    public func consumerIntegrityChecks() async throws -> [BusinessDataDomain: Bool] {
        var results: [BusinessDataDomain: Bool] = [:]
        for (domain, recorder) in remainingConsumers { results[domain] = try await recorder.integrityCheck() }
        return results
    }
}
