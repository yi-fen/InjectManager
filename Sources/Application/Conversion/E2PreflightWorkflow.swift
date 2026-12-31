import Foundation

public struct E2PreflightWorkflowResult: Sendable {
    public let assessment: E2ConversionAssessment
    public let persistedEvidence: E2EvidenceRecord?
}

/// Application-level E2 hand-off: assess once, persist only a complete preflight record.
/// No conversion, package mutation, installer or deployment port is available here.
public struct E2PreflightWorkflow: Sendable {
    private let architecture: E2ConversionArchitectureService
    private let persistence: E2EvidencePersistenceService

    public init(architecture: E2ConversionArchitectureService, persistence: E2EvidencePersistenceService) {
        self.architecture = architecture
        self.persistence = persistence
    }

    public func execute(taskIdentifier: String, manifest: E1InputBatchManifest,
                        analysis: E1PackageAnalysisResult, source: DEBInspectionEvidence,
                        environment: DeviceEnvironmentSnapshot,
                        binaryEvidence: E2BinaryEvidenceEnvelope?,
                        packageEvidence: E2PackageEvidenceEnvelope?, now: Date = .now) async throws -> E2PreflightWorkflowResult {
        let assessment = architecture.assess(taskIdentifier: taskIdentifier, manifest: manifest,
            analysis: analysis, source: source, environment: environment,
            binaryEvidence: binaryEvidence, packageEvidence: packageEvidence, now: now)
        guard assessment.status == .preflightComplete,
              let packageEvidence, let binaryEvidence else {
            return .init(assessment: assessment, persistedEvidence: nil)
        }
        let record = try await persistence.persist(packageEvidence: packageEvidence,
            binaryEvidence: binaryEvidence, assessment: assessment, now: now)
        return .init(assessment: assessment, persistedEvidence: record)
    }
}
