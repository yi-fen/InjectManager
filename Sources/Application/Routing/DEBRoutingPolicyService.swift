import Foundation

/// Application orchestration adapter: loads the user's persisted policy, combines it with
/// E1 DEB facts and E7 environment facts, and atomically records the decision beside the staged job.
/// It never executes conversion, Patcher hand-off, DPKG, Managed installation or privileged writes.
public actor DEBRoutingPolicyService {
    private let settings: any UserSettingsRepository
    private let policy: DEBRoutingPolicy
    private let decisionRoot: URL?
    public init(settings: any UserSettingsRepository, decisionRoot: URL? = nil, policy: DEBRoutingPolicy = .init()) {
        self.settings = settings; self.decisionRoot = decisionRoot; self.policy = policy
    }

    @discardableResult
    public func decide(jobIdentifier: String, evidence: DEBInspectionEvidence,
                       environment: EnvironmentInjectionProfile,
                       conversionOutcome: DEBConversionRouteOutcome = .notAttempted,
                       convertedEvidence: DEBInspectionEvidence? = nil,
                       managedAdmission: ManagedPackageAdmissionEvidence? = nil,
                       persistTo decisionFileURL: URL? = nil) async throws -> DEBRoutingDecision {
        let current = try await settings.load()
        let rawDecision = policy.decide(jobIdentifier: jobIdentifier, evidence: evidence,
            device: environment.environment, settings: current.debInstallation,
            conversionOutcome: conversionOutcome, convertedEvidence: convertedEvidence,
            managedAdmission: managedAdmission)
        let decision = Self.attachingE7(rawDecision, profile: environment)
        let destination = decisionFileURL ?? decisionRoot?.appendingPathComponent(jobIdentifier, isDirectory: true)
            .appendingPathComponent("deb-route-decision.plist")
        if let destination {
            try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
            let encoder = PropertyListEncoder(); encoder.outputFormat = .binary
            try encoder.encode(decision).write(to: destination, options: .atomic)
        }
        return decision
    }
    /// Evaluates each DEB in an E1 batch independently. A batch containing multiple packages
    /// must not collapse their ownership into one route. Non-DEB inputs are intentionally ignored here.
    @discardableResult
    public func decide(e1Result: E1PackageAnalysisResult, environment: EnvironmentInjectionProfile,
                       conversionOutcomesBySourceSHA256: [String: DEBConversionRouteOutcome] = [:],
                       convertedEvidenceBySourceSHA256: [String: DEBInspectionEvidence] = [:],
                       admissionsBySourceSHA256: [String: ManagedPackageAdmissionEvidence] = [:],
                       persistTo decisionFileURL: URL? = nil) async throws -> DEBRoutingDecisionSet {
        let current = try await settings.load()
        let decisions = e1Result.inputs.compactMap { input -> DEBInspectionEvidence? in input.debEvidence }
            .map { evidence in
                let decision = policy.decide(jobIdentifier: e1Result.installJobIdentifier, evidence: evidence,
                    device: environment.environment, settings: current.debInstallation,
                    conversionOutcome: evidence.provenance.sourceSHA256.flatMap { conversionOutcomesBySourceSHA256[$0] } ?? .notAttempted,
                    convertedEvidence: evidence.provenance.sourceSHA256.flatMap { convertedEvidenceBySourceSHA256[$0] },
                    managedAdmission: evidence.provenance.sourceSHA256.flatMap { admissionsBySourceSHA256[$0] })
                return DEBRoutingDecision(schemaVersion: decision.schemaVersion, policyVersion: decision.policyVersion,
                    settingsSnapshot: decision.settingsSnapshot, jobIdentifier: decision.jobIdentifier,
                    sourceSHA256: decision.sourceSHA256, executionArtifactSHA256: decision.executionArtifactSHA256,
            businessType: decision.businessType, integrity: decision.integrity,
                    packageLayout: decision.packageLayout, deviceEnvironment: decision.deviceEnvironment,
                    action: decision.action, installationOwner: decision.installationOwner, reason: decision.reason,
                    conversionRequired: decision.conversionRequired, diagnostics: decision.diagnostics, decidedAt: decision.decidedAt,
                    sourceE1BatchIdentifier: e1Result.batchIdentifier, sourceE1AnalysisDigest: e1Result.inputManifestDigest,
                    sourceE7ProfileCapturedAt: environment.capturedAt,
                    sourceE7DeploymentPreflight: environment.gate.deploymentPreflight,
                    sourceE7AnalysisGate: environment.gate.analysis)
            }
        let set = DEBRoutingDecisionSet(jobIdentifier: e1Result.installJobIdentifier, decisions: decisions)
        let destination = decisionFileURL ?? decisionRoot?.appendingPathComponent(e1Result.batchIdentifier, isDirectory: true)
            .appendingPathComponent("deb-route-decisions.plist")
        if let destination {
            try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
            let encoder = PropertyListEncoder(); encoder.outputFormat = .binary
            try encoder.encode(set).write(to: destination, options: .atomic)
        }
        return set
    }


    private static func attachingE7(_ decision: DEBRoutingDecision, profile: EnvironmentInjectionProfile) -> DEBRoutingDecision {
        DEBRoutingDecision(schemaVersion: decision.schemaVersion, policyVersion: decision.policyVersion,
            settingsSnapshot: decision.settingsSnapshot, jobIdentifier: decision.jobIdentifier,
            sourceSHA256: decision.sourceSHA256, executionArtifactSHA256: decision.executionArtifactSHA256,
            businessType: decision.businessType, integrity: decision.integrity,
            packageLayout: decision.packageLayout, deviceEnvironment: decision.deviceEnvironment,
            action: decision.action, installationOwner: decision.installationOwner, reason: decision.reason,
            conversionRequired: decision.conversionRequired, diagnostics: decision.diagnostics, decidedAt: decision.decidedAt,
            sourceE1BatchIdentifier: decision.sourceE1BatchIdentifier, sourceE1AnalysisDigest: decision.sourceE1AnalysisDigest,
            sourceE7ProfileCapturedAt: profile.capturedAt,
            sourceE7DeploymentPreflight: profile.gate.deploymentPreflight,
            sourceE7AnalysisGate: profile.gate.analysis)
    }

}
