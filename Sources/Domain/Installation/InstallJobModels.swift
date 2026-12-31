import Foundation

public struct InstallJobID: Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawValue: String
    public init(_ rawValue: String = UUID().uuidString.lowercased()) { self.rawValue = rawValue }
    public var description: String { rawValue }
}

public enum InstallJobOperation: String, Codable, Sendable { case importPackage, install, update, reinstall, uninstall, deployConfiguration, recover }
public enum InstallJobState: String, Codable, Sendable {
    case accepted, inputIdentified, packageClassified, routeSelected, awaitingUserDecision
    case analysisPrepared, installationPlanned, executing, verifying, inventoryCommitting
    case configurationDeploying, completed, rejected, unsupported, failed, failedRolledBack, needsReconciliation
}

public struct InstallJob: Codable, Equatable, Sendable, Identifiable {
    public let id: InstallJobID
    public let operation: InstallJobOperation
    public var state: InstallJobState
    public var revision: Int64
    public let createdAt: Date
    public var updatedAt: Date
    public var lastFailureCode: String?

    public init(id: InstallJobID = .init(), operation: InstallJobOperation, now: Date = .now) {
        self.id = id; self.operation = operation; self.state = .accepted
        self.revision = 0; self.createdAt = now; self.updatedAt = now; self.lastFailureCode = nil
    }
}

public enum InstallJobEvent: Sendable {
    case inputIdentified, packageClassified, routeSelected, awaitUserDecision
    case analysisPrepared, installationPlanned, executionStarted, verificationStarted
    case inventoryCommitStarted, configurationDeploymentStarted, completed
    case rejected(code: String), unsupported(code: String), failed(code: String)
    case rolledBack, reconciliationRequired(code: String), reconciliationConfirmedCommitted, reconciliationConfirmedRolledBack
}

public enum InstallJobTransitionError: Error, Equatable { case invalidTransition(from: InstallJobState, event: String) }

public enum InstallJobReducer {
    public static func reduce(_ job: InstallJob, event: InstallJobEvent, now: Date = .now) throws -> InstallJob {
        var next = job
        let target: InstallJobState
        switch (job.state, event) {
        case (.accepted, .inputIdentified): target = .inputIdentified
        case (.inputIdentified, .packageClassified): target = .packageClassified
        case (.packageClassified, .routeSelected): target = .routeSelected
        case (.routeSelected, .awaitUserDecision): target = .awaitingUserDecision
        case (.routeSelected, .analysisPrepared), (.awaitingUserDecision, .analysisPrepared): target = .analysisPrepared
        case (.analysisPrepared, .installationPlanned), (.routeSelected, .installationPlanned): target = .installationPlanned
        case (.installationPlanned, .executionStarted): target = .executing
        case (.executing, .verificationStarted): target = .verifying
        case (.verifying, .inventoryCommitStarted): target = .inventoryCommitting
        case (.inventoryCommitting, .configurationDeploymentStarted): target = .configurationDeploying
        case (.inventoryCommitting, .completed), (.configurationDeploying, .completed): target = .completed
        case (.accepted, .rejected), (.inputIdentified, .rejected), (.packageClassified, .rejected), (.routeSelected, .rejected), (.awaitingUserDecision, .rejected), (.installationPlanned, .rejected): target = .rejected
        case (.accepted, .unsupported), (.inputIdentified, .unsupported), (.packageClassified, .unsupported), (.routeSelected, .unsupported): target = .unsupported
        case (_, .failed): target = .failed
        case (.failed, .rolledBack), (.executing, .rolledBack), (.verifying, .rolledBack): target = .failedRolledBack
        case (_, .reconciliationRequired): target = .needsReconciliation
        case (.needsReconciliation, .reconciliationConfirmedCommitted): target = .completed
        case (.needsReconciliation, .reconciliationConfirmedRolledBack): target = .failedRolledBack
        default: throw InstallJobTransitionError.invalidTransition(from: job.state, event: event.name)
        }
        next.state = target
        switch event {
        case .rejected(let code), .unsupported(let code), .failed(let code), .reconciliationRequired(let code): next.lastFailureCode = code
        default: break
        }
        next.revision += 1; next.updatedAt = now
        return next
    }
}

private extension InstallJobEvent {
    var name: String {
        switch self {
        case .inputIdentified: "inputIdentified"; case .packageClassified: "packageClassified"
        case .routeSelected: "routeSelected"; case .awaitUserDecision: "awaitUserDecision"
        case .analysisPrepared: "analysisPrepared"; case .installationPlanned: "installationPlanned"
        case .executionStarted: "executionStarted"; case .verificationStarted: "verificationStarted"
        case .inventoryCommitStarted: "inventoryCommitStarted"; case .configurationDeploymentStarted: "configurationDeploymentStarted"
        case .completed: "completed"; case .rejected: "rejected"; case .unsupported: "unsupported"
        case .failed: "failed"; case .rolledBack: "rolledBack"; case .reconciliationRequired: "reconciliationRequired"
        case .reconciliationConfirmedCommitted: "reconciliationConfirmedCommitted"; case .reconciliationConfirmedRolledBack: "reconciliationConfirmedRolledBack"
        }
    }
}


public enum DPKGExecutionPhase: String, Codable, Sendable { case prepared, executing, commandReturned, verifying, inventoryCommitting, needsReconciliation, committed, rolledBack }
public struct DPKGExecutionIntent: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let jobID: InstallJobID
    public let operation: InstallJobOperation
    public let packageIdentifier: String
    public let requestedVersion: String
    public let previousVersion: String?
    public let architecture: String?
    public let debSHA256: String?
    public let purge: Bool
    public var phase: DPKGExecutionPhase
    public let createdAt: Date
    public var updatedAt: Date
    public var lastDiagnostic: String?
    /// Immutable E1/E7 routing evidence copied into the durable execution intent.
    /// Optional fields preserve decoding of intents written by earlier builds.
    public let routingDecisionDigest: String?
    public let sourceBusinessType: E1PackageBusinessType?
    public let sourceIntegrity: DEBIntegrityState?
    public let sourceLayout: DEBPackageLayout?
    public let e7Environment: DeviceEnvironmentKind?
    public let e7DecisionReason: DEBRoutingReason?
    public let e7Action: DEBRoutingAction?
    public let e7InstallationOwner: PackageInstallationOwner?
    public let e7PolicyVersion: String?
    public let e1SourceSHA256: String?
    public let executionArtifactSHA256: String?
    public let e1BatchIdentifier: String?
    public let e1AnalysisDigest: String?
    public let e7ProfileCapturedAt: Date?
    public let e7DeploymentPreflight: DeploymentPreflightState?
    public let e7AnalysisGate: EnvironmentGateState?
    public init(jobID: InstallJobID, operation: InstallJobOperation, packageIdentifier: String, requestedVersion: String = "", previousVersion: String? = nil, architecture: String? = nil, debSHA256: String? = nil, purge: Bool = false, phase: DPKGExecutionPhase = .prepared, routingDecision: DEBRoutingDecision? = nil, now: Date = .now) {
        self.id = jobID.rawValue; self.jobID = jobID; self.operation = operation; self.packageIdentifier = packageIdentifier
        self.requestedVersion = requestedVersion; self.previousVersion = previousVersion; self.architecture = architecture
        self.debSHA256 = debSHA256?.lowercased(); self.purge = purge; self.phase = phase; self.createdAt = now; self.updatedAt = now; self.lastDiagnostic = nil
        self.routingDecisionDigest = routingDecision?.evidenceDigest
        self.sourceBusinessType = routingDecision?.businessType
        self.sourceIntegrity = routingDecision?.integrity
        self.sourceLayout = routingDecision?.packageLayout
        self.e7Environment = routingDecision?.deviceEnvironment
        self.e7DecisionReason = routingDecision?.reason
        self.e7Action = routingDecision?.action
        self.e7InstallationOwner = routingDecision?.installationOwner
        self.e7PolicyVersion = routingDecision?.policyVersion
        self.e1SourceSHA256 = routingDecision?.sourceSHA256?.lowercased()
        self.executionArtifactSHA256 = routingDecision?.executionArtifactSHA256?.lowercased()
        self.e1BatchIdentifier = routingDecision?.sourceE1BatchIdentifier
        self.e1AnalysisDigest = routingDecision?.sourceE1AnalysisDigest
        self.e7ProfileCapturedAt = routingDecision?.sourceE7ProfileCapturedAt
        self.e7DeploymentPreflight = routingDecision?.sourceE7DeploymentPreflight
        self.e7AnalysisGate = routingDecision?.sourceE7AnalysisGate
    }
}
