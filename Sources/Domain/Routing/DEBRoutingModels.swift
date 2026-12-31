import Foundation

/// The two and only two installation ownership lanes. Patcher and conversion are
/// preprocessing/hand-off actions, never independent installation owners.
public enum PackageInstallationOwner: String, Codable, Sendable { case dpkgPackage, managedPackage, unassigned }
public enum DEBRoutingAction: String, Codable, Sendable {
    case installOriginalWithDPKG
    case installConvertedDEBWithDPKG
    case convertWholeDEBWithE2
    case handoffOriginalToRootHidePatcher
    case managedPackageAdmissionRequired
    case managedPackageInstallCandidate
    case stop
    case manualReview
}
public enum DEBConversionRouteOutcome: String, Codable, Sendable {
    case notAttempted
    case validatedSuccess
    case definitiveFailure
    case unsupported
    case executionUnavailable
    case outputRejectedByIntegrity
    case timeout
    case cancelled
    case crashed
    case indeterminate

    /// Converts the formal E2 result into the application routing vocabulary.
    /// A produced artifact is only a success candidate: the routing policy still
    /// requires independently re-inspected DEB evidence before selecting DPKG.
    public init(e2Outcome: E2ConversionExecutionOutcome) {
        switch e2Outcome {
        case .convertedArtifactProduced: self = .validatedSuccess
        case .definitiveFailure: self = .definitiveFailure
        case .unsupported: self = .unsupported
        case .executionUnavailable: self = .executionUnavailable
        case .outputRejected: self = .outputRejectedByIntegrity
        case .timeout: self = .timeout
        case .cancelled: self = .cancelled
        case .crashed: self = .crashed
        case .indeterminate: self = .indeterminate
        }
    }
}

public enum DEBRoutingReason: String, Codable, Sendable {
    case completeAndEnvironmentCompatible
    case completeEnvironmentMismatch
    case convertedArtifactValidated
    case conversionOutcomeUncertain
    case conversionUnsupported
    case conversionExecutionUnavailable
    case conversionOutputRejected
    case conversionTimedOut
    case conversionCancelled
    case completeSoftwareConversionFailedPatcherEnabled
    case completeSoftwareConversionFailedPatcherDisabled
    case completePluginConversionFailedManagedEnabled
    case completePluginConversionFailedManagedDisabled
    case incompletePluginManagedEnabled
    case incompletePluginManagedDisabledDPKG
    case incompleteSoftwareDPKGEnabled
    case incompleteSoftwareDPKGDisabled
    case unknownDPKGEnabled
    case unknownDPKGDisabled
    case mixedBusinessType
    case invalidIntegrity
    case integrityUnresolved
    case environmentUnknownOrConflicting
    case managedAdmissionInsufficient
    case managedAdmissionPassed
    case unsupportedLayout
    case batchRequiresSeparateDecisions
    case businessTypeUnresolved
}

/// Evidence needed before a candidate can become a Managed install plan.
/// A route decision alone never creates Managed Package ownership; E6 receipt + E8 registration do that.
public struct ManagedPackageAdmissionEvidence: Codable, Equatable, Sendable {
    public let pluginIdentityConfirmed: Bool
    public let payloadReadable: Bool
    public let componentManifestComplete: Bool
    public let deploymentPathsSupported: Bool
    public let noDPKGFileOwnershipConflict: Bool
    public let lifecycleAndRollbackSupported: Bool
    public let packageLevelPluginOnlyConfirmed: Bool
    public let diagnostics: [String]
    public init(pluginIdentityConfirmed: Bool, payloadReadable: Bool, componentManifestComplete: Bool,
                deploymentPathsSupported: Bool, noDPKGFileOwnershipConflict: Bool,
                lifecycleAndRollbackSupported: Bool, packageLevelPluginOnlyConfirmed: Bool,
                diagnostics: [String] = []) {
        self.pluginIdentityConfirmed = pluginIdentityConfirmed; self.payloadReadable = payloadReadable
        self.componentManifestComplete = componentManifestComplete; self.deploymentPathsSupported = deploymentPathsSupported
        self.noDPKGFileOwnershipConflict = noDPKGFileOwnershipConflict
        self.lifecycleAndRollbackSupported = lifecycleAndRollbackSupported
        self.packageLevelPluginOnlyConfirmed = packageLevelPluginOnlyConfirmed; self.diagnostics = diagnostics
    }
    public var isEligible: Bool {
        pluginIdentityConfirmed && payloadReadable && componentManifestComplete && deploymentPathsSupported &&
        noDPKGFileOwnershipConflict && lifecycleAndRollbackSupported && packageLevelPluginOnlyConfirmed
    }
    public var failedRequirements: [String] {
        var values: [String] = []
        if !pluginIdentityConfirmed { values.append("插件身份未确认") }
        if !payloadReadable { values.append("Payload 不可完整读取") }
        if !componentManifestComplete { values.append("组件 Manifest 不完整") }
        if !deploymentPathsSupported { values.append("部署路径不受支持") }
        if !noDPKGFileOwnershipConflict { values.append("存在 DPKG 文件所有权冲突或无法排除冲突") }
        if !lifecycleAndRollbackSupported { values.append("安装/卸载/回滚生命周期无法保证") }
        if !packageLevelPluginOnlyConfirmed { values.append("未证明整个 Package 仅包含获准插件内容") }
        return values
    }
}

public struct DEBRoutingDecision: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let policyVersion: String
    public let settingsSnapshot: DEBInstallationPolicySettings
    public let jobIdentifier: String
    public let sourceSHA256: String?
    /// SHA-256 of the exact DEB artifact handed to DPKG (may differ after E2 conversion).
    public let executionArtifactSHA256: String?
    public let businessType: E1PackageBusinessType
    public let integrity: DEBIntegrityState
    public let packageLayout: DEBPackageLayout
    public let deviceEnvironment: DeviceEnvironmentKind
    public let action: DEBRoutingAction
    public let installationOwner: PackageInstallationOwner
    public let reason: DEBRoutingReason
    public let conversionRequired: Bool
    public let diagnostics: [String]
    public let decidedAt: Date
    public let sourceE1BatchIdentifier: String?
    public let sourceE1AnalysisDigest: String?
    public let sourceE7ProfileCapturedAt: Date?
    public let sourceE7DeploymentPreflight: DeploymentPreflightState?
    public let sourceE7AnalysisGate: EnvironmentGateState?
    /// Stable digest persisted with E6 execution intent so crash recovery can prove
    /// which E1 classification and E7 routing policy authorized the operation.
    public var evidenceDigest: String {
        // Keep the digest preimage explicitly typed and append fields in a stable order.
        // Splitting this expression also avoids pathological type-checking cost in Swift 5.9.
        var fields: [String] = []
        fields.reserveCapacity(25 + diagnostics.count)
        fields.append(String(schemaVersion))
        fields.append(policyVersion)
        fields.append(jobIdentifier)
        fields.append(sourceSHA256?.lowercased() ?? "")
        fields.append(executionArtifactSHA256?.lowercased() ?? "")
        fields.append(businessType.rawValue)
        fields.append(integrity.rawValue)
        fields.append(packageLayout.rawValue)
        fields.append(deviceEnvironment.rawValue)
        fields.append(action.rawValue)
        fields.append(installationOwner.rawValue)
        fields.append(reason.rawValue)
        fields.append(conversionRequired ? "1" : "0")
        fields.append(String(decidedAt.timeIntervalSince1970))
        fields.append(sourceE1BatchIdentifier ?? "")
        fields.append(sourceE1AnalysisDigest ?? "")
        fields.append(String(sourceE7ProfileCapturedAt?.timeIntervalSince1970 ?? 0))
        fields.append(sourceE7DeploymentPreflight?.rawValue ?? "")
        fields.append(sourceE7AnalysisGate?.rawValue ?? "")
        fields.append(settingsSnapshot.completeSoftwareConversionFailureToRootHidePatcher ? "1" : "0")
        fields.append(settingsSnapshot.completePluginConversionFailureToManaged ? "1" : "0")
        fields.append(settingsSnapshot.unknownDEBToDPKG ? "1" : "0")
        fields.append(settingsSnapshot.incompletePluginDEBToManaged ? "1" : "0")
        fields.append(settingsSnapshot.incompleteSoftwareDEBToDPKG ? "1" : "0")
        fields.append(contentsOf: diagnostics.sorted())
        return SHA256Digest.hex(Data(fields.joined(separator: "\u{1f}").utf8))
    }
    public init(schemaVersion: Int = 1, policyVersion: String = "injectmanager-deb-routing/1.0.0",
                settingsSnapshot: DEBInstallationPolicySettings = .init(), jobIdentifier: String,
                sourceSHA256: String?, executionArtifactSHA256: String? = nil, businessType: E1PackageBusinessType,
                integrity: DEBIntegrityState, packageLayout: DEBPackageLayout, deviceEnvironment: DeviceEnvironmentKind,
                action: DEBRoutingAction, installationOwner: PackageInstallationOwner, reason: DEBRoutingReason,
                conversionRequired: Bool = false, diagnostics: [String] = [], decidedAt: Date = .now,
                sourceE1BatchIdentifier: String? = nil, sourceE1AnalysisDigest: String? = nil,
                sourceE7ProfileCapturedAt: Date? = nil, sourceE7DeploymentPreflight: DeploymentPreflightState? = nil,
                sourceE7AnalysisGate: EnvironmentGateState? = nil) {
        self.schemaVersion = schemaVersion; self.policyVersion = policyVersion; self.settingsSnapshot = settingsSnapshot
        self.jobIdentifier = jobIdentifier; self.sourceSHA256 = sourceSHA256
        self.executionArtifactSHA256 = executionArtifactSHA256?.lowercased() ?? sourceSHA256?.lowercased()
        self.businessType = businessType; self.integrity = integrity; self.packageLayout = packageLayout
        self.deviceEnvironment = deviceEnvironment; self.action = action; self.installationOwner = installationOwner
        self.reason = reason; self.conversionRequired = conversionRequired; self.diagnostics = diagnostics; self.decidedAt = decidedAt
        self.sourceE1BatchIdentifier = sourceE1BatchIdentifier
        self.sourceE1AnalysisDigest = sourceE1AnalysisDigest?.lowercased()
        self.sourceE7ProfileCapturedAt = sourceE7ProfileCapturedAt
        self.sourceE7DeploymentPreflight = sourceE7DeploymentPreflight
        self.sourceE7AnalysisGate = sourceE7AnalysisGate
    }
}

public struct DEBRoutingDecisionSet: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let jobIdentifier: String
    public let decisions: [DEBRoutingDecision]
    public let generatedAt: Date
    public init(schemaVersion: Int = 1, jobIdentifier: String, decisions: [DEBRoutingDecision], generatedAt: Date = .now) {
        self.schemaVersion = schemaVersion; self.jobIdentifier = jobIdentifier
        self.decisions = decisions; self.generatedAt = generatedAt
    }
}
