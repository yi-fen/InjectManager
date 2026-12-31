import Foundation

public enum DeviceEnvironmentKind: String, Codable, CaseIterable, Sendable { case rootful, rootless, rootHide, unknown }
public enum EnvironmentEvidenceStrength: String, Codable, Sendable { case decisive, supporting, conflicting, insufficient }
public enum DetectionConfidence: String, Codable, Sendable { case high, medium, low }

public struct EnvironmentEvidence: Codable, Equatable, Sendable {
    public let identifier: String
    public let observedValue: String
    public let source: String
    public let strength: EnvironmentEvidenceStrength
    public init(identifier: String, observedValue: String, source: String, strength: EnvironmentEvidenceStrength) {
        self.identifier = identifier; self.observedValue = observedValue; self.source = source; self.strength = strength
    }
}

public struct DeviceEnvironmentSnapshot: Codable, Equatable, Sendable {
    public let environment: DeviceEnvironmentKind
    public let jailbreakRoot: String?
    public let rootSource: String
    public let osVersion: String
    public let architecture: String
    public let evidence: [EnvironmentEvidence]
    public let detectedAt: Date
    public let hasConflict: Bool
    public var detectionConfidence: DetectionConfidence {
        guard environment != .unknown, !hasConflict, let root = jailbreakRoot else { return .low }
        let prefix = environment == .rootHide ? "roothide." : environment == .rootless ? "rootless." : "rootful."
        let relevant = evidence.filter { $0.identifier.hasPrefix(prefix) && ($0.source == root || $0.source.hasPrefix(root == "/" ? "/" : root + "/")) }
        if relevant.contains(where: { $0.strength == .decisive }) && relevant.contains(where: { $0.strength == .supporting }) { return .high }
        return relevant.contains(where: { $0.strength == .decisive }) ? .medium : .low
    }
    public init(environment: DeviceEnvironmentKind, jailbreakRoot: String? = nil, rootSource: String = "unresolved",
                osVersion: String, architecture: String, evidence: [EnvironmentEvidence], detectedAt: Date = .now, hasConflict: Bool = false) {
        self.environment = environment; self.jailbreakRoot = jailbreakRoot; self.rootSource = rootSource
        self.osVersion = osVersion; self.architecture = architecture; self.evidence = evidence
        self.detectedAt = detectedAt; self.hasConflict = hasConflict
    }
    public static var unavailable: Self {
        .init(environment: .unknown, osVersion: ProcessInfo.processInfo.operatingSystemVersionString, architecture: "unknown",
              evidence: [.init(identifier: "environment.not-yet-detected", observedValue: "not detected", source: "startup", strength: .insufficient)])
    }
}

public enum InjectionFrameworkKind: String, Codable, CaseIterable, Sendable { case elleKit, substitute, libhooker, cydiaSubstrate, unknown }
public enum FrameworkInstallationState: String, Codable, Sendable { case installed, notDetected, conflicting, unknown }
public enum FrameworkRuntimeState: String, Codable, Sendable { case unknown, loaderDetected, processLoadUnverified, runtimeVerified }
public enum FrameworkCapabilityState: String, Codable, Sendable { case supported, unsupported, unknown }
public enum FrameworkEvidenceStrength: String, Codable, Sendable { case decisive, strong, supporting, aliasOnly, conflicting, insufficient }
public enum FrameworkCompatibilitySurface: String, Codable, CaseIterable, Sendable { case substrateAPI, libhookerAPI, cydiaSubstrateFramework, mobileSubstrateDirectory, tweakInjectDirectory }

public struct InjectionFrameworkEvidence: Codable, Equatable, Sendable {
    public let identifier: String; public let observedValue: String; public let source: String; public let strength: FrameworkEvidenceStrength
    public init(identifier: String, observedValue: String, source: String, strength: FrameworkEvidenceStrength) {
        self.identifier = identifier; self.observedValue = observedValue; self.source = source; self.strength = strength
    }
}
public struct FrameworkCapabilities: Codable, Equatable, Sendable {
    public let filterPlists: FrameworkCapabilityState
    public let substrateAPI: FrameworkCapabilityState
    public let libhookerAPI: FrameworkCapabilityState
    public let managedInjectionDirectory: FrameworkCapabilityState
    public init(filterPlists: FrameworkCapabilityState = .unknown, substrateAPI: FrameworkCapabilityState = .unknown,
                libhookerAPI: FrameworkCapabilityState = .unknown, managedInjectionDirectory: FrameworkCapabilityState = .unknown) {
        self.filterPlists = filterPlists; self.substrateAPI = substrateAPI; self.libhookerAPI = libhookerAPI
        self.managedInjectionDirectory = managedInjectionDirectory
    }
}
public struct InjectionFrameworkSnapshot: Codable, Equatable, Sendable {
    public let framework: InjectionFrameworkKind
    /// Package identity/version are package-manager evidence, not proof of the loaded binary version.
    public let packageIdentifier: String?
    public let version: String?
    public let installationState: FrameworkInstallationState; public let runtimeState: FrameworkRuntimeState
    public let capabilities: FrameworkCapabilities; public let compatibilitySurfaces: [FrameworkCompatibilitySurface]
    public let evidence: [InjectionFrameworkEvidence]; public let conflicts: [String]; public let detectedAt: Date
    public var supportsFilterPlists: Bool { capabilities.filterPlists == .supported }
    public var identityConfidence: DetectionConfidence {
        guard installationState == .installed, conflicts.isEmpty else { return .low }
        if evidence.contains(where: { $0.strength == .decisive }) && evidence.contains(where: { $0.strength == .strong }) { return .high }
        return evidence.contains(where: { $0.strength == .decisive }) ? .medium : .low
    }
    public init(framework: InjectionFrameworkKind = .unknown, packageIdentifier: String? = nil, version: String? = nil,
                installationState: FrameworkInstallationState = .unknown, runtimeState: FrameworkRuntimeState = .unknown,
                capabilities: FrameworkCapabilities = .init(), compatibilitySurfaces: [FrameworkCompatibilitySurface] = [],
                evidence: [InjectionFrameworkEvidence] = [], conflicts: [String] = [], detectedAt: Date = .now) {
        self.framework = framework; self.packageIdentifier = packageIdentifier; self.version = version; self.installationState = installationState; self.runtimeState = runtimeState
        self.capabilities = capabilities; self.compatibilitySurfaces = compatibilitySurfaces; self.evidence = evidence
        self.conflicts = conflicts; self.detectedAt = detectedAt
    }
    public static var unavailable: Self { .init(evidence: [.init(identifier: "framework.not-yet-detected", observedValue: "not detected", source: "startup", strength: .insufficient)]) }
}

public enum InjectionPathRole: String, Codable, CaseIterable, Sendable {
    case frameworkBinary, loaderExecutable, loaderLibrary, primaryInjectionDirectory, compatibilityAlias
    case bundleTweakDirectory, filterPlistDirectory, disabledTweakDirectory, launchDaemonConfiguration, supportLibrary, unknown
}
public enum InjectionPathConfidence: String, Codable, Sendable { case verified, strong, supporting, aliasOnly, unknown }
public struct InjectionPathRecord: Identifiable, Codable, Equatable, Sendable {
    public var id: String { "\(role.rawValue):\(path)" }
    public let framework: InjectionFrameworkKind; public let role: InjectionPathRole; public let path: String
    public let exists: Bool; public let isSymbolicLink: Bool; public let resolvedDestination: String?
    public let confidence: InjectionPathConfidence; public let source: String
    public init(framework: InjectionFrameworkKind, role: InjectionPathRole, path: String, exists: Bool,
                isSymbolicLink: Bool = false, resolvedDestination: String? = nil, confidence: InjectionPathConfidence, source: String) {
        self.framework = framework; self.role = role; self.path = path; self.exists = exists; self.isSymbolicLink = isSymbolicLink
        self.resolvedDestination = resolvedDestination; self.confidence = confidence; self.source = source
    }
}
public struct InjectionPathSnapshot: Codable, Equatable, Sendable {
    public let records: [InjectionPathRecord]; public let warnings: [String]; public let detectedAt: Date
    public init(records: [InjectionPathRecord] = [], warnings: [String] = [], detectedAt: Date = .now) {
        self.records = records; self.warnings = warnings; self.detectedAt = detectedAt
    }
    public static var unavailable: Self { .init(warnings: ["尚未执行注入位置识别"]) }
}

public enum EnvironmentGateState: String, Codable, Sendable { case allowed, blocked, requiresReview }
public enum DeploymentPreflightState: String, Codable, Sendable { case candidate, blocked, unknown }
public struct EnvironmentGateDecision: Codable, Equatable, Sendable {
    public let analysis: EnvironmentGateState
    public let filterConfiguration: EnvironmentGateState
    public let deploymentPreflight: DeploymentPreflightState
    public let reasons: [String]
    /// Read-only environment/path assessment. It does not select or restrict the shared execution caller.
    public init(analysis: EnvironmentGateState, filterConfiguration: EnvironmentGateState,
                deploymentPreflight: DeploymentPreflightState, reasons: [String]) {
        self.analysis = analysis; self.filterConfiguration = filterConfiguration
        self.deploymentPreflight = deploymentPreflight; self.reasons = reasons
    }
}

public enum FilterDimension: String, Codable, CaseIterable, Sendable { case bundles, classes, executables, coreFoundationVersion, mode }
public enum FilterDimensionCapability: String, Codable, Sendable { case documented, compatibilityAssumed, unsupported, unknown }
public struct FilterDimensionSupport: Codable, Equatable, Sendable {
    public let dimension: FilterDimension
    public let capability: FilterDimensionCapability
    public init(dimension: FilterDimension, capability: FilterDimensionCapability) {
        self.dimension = dimension; self.capability = capability
    }
}
public enum FilterSchemaVerification: String, Codable, Sendable { case documented, deviceVerified, unknown }
public struct FilterCapabilityProfile: Codable, Equatable, Sendable {
    public let framework: InjectionFrameworkKind
    public let schemaIdentifier: String
    public let filterPlistCapability: FrameworkCapabilityState
    public let dimensions: [FilterDimensionSupport]
    public let topLevelFlags: [String]
    public let supportsModeAny: Bool
    public let schemaVerification: FilterSchemaVerification
    public let mayRewriteExistingFilter: Bool
    public let unsupportedKeys: [String]
    public let evidenceSources: [String]
    public let notes: [String]
    public init(framework: InjectionFrameworkKind, schemaIdentifier: String? = nil,
                filterPlistCapability: FrameworkCapabilityState,
                dimensions: [FilterDimensionSupport] = FilterDimension.allCases.map { .init(dimension: $0, capability: .unknown) },
                topLevelFlags: [String] = [], supportsModeAny: Bool = false,
                schemaVerification: FilterSchemaVerification = .unknown, mayRewriteExistingFilter: Bool = false,
                unsupportedKeys: [String] = ["Methods", "Selectors", "Ivars", "Properties"],
                evidenceSources: [String] = [], notes: [String] = []) {
        self.framework = framework; self.schemaIdentifier = schemaIdentifier ?? "filter-schema.\(framework.rawValue).unversioned"
        self.filterPlistCapability = filterPlistCapability; self.dimensions = dimensions; self.topLevelFlags = topLevelFlags
        self.supportsModeAny = supportsModeAny; self.schemaVerification = schemaVerification
        self.mayRewriteExistingFilter = mayRewriteExistingFilter; self.unsupportedKeys = unsupportedKeys
        self.evidenceSources = evidenceSources; self.notes = notes
    }
}

public struct PlatformEnvironmentIdentity: Codable, Equatable, Sendable {
    public let platform: String
    public let operatingSystemVersion: String
    public let architecture: String
    public let osMajorVersion: Int?
    public let osMinorVersion: Int?
    public let osPatchVersion: Int?
    public let buildVersion: String?
    public init(platform: String, operatingSystemVersion: String, architecture: String,
                osMajorVersion: Int? = nil, osMinorVersion: Int? = nil, osPatchVersion: Int? = nil,
                buildVersion: String? = nil) {
        self.platform = platform; self.operatingSystemVersion = operatingSystemVersion; self.architecture = architecture
        self.osMajorVersion = osMajorVersion; self.osMinorVersion = osMinorVersion
        self.osPatchVersion = osPatchVersion; self.buildVersion = buildVersion
    }
}

public enum FrameworkVersionTrust: String, Codable, Sendable {
    case unavailable, packageMetadataOnly, binaryMetadataUnbound, binaryIdentityVerified, binaryVerified, runtimeProbeOnly, conflicting
}
public enum FrameworkVersionScope: String, Codable, Sendable { case documentationUnpinned, versionRangeVerified }
public struct FrameworkVersionAssessment: Codable, Equatable, Sendable {
    public let framework: InjectionFrameworkKind
    public let packageIdentifier: String?
    public let packageVersion: String?
    public let binaryVersion: String?
    public let runtimeVersion: String?
    public let trust: FrameworkVersionTrust
    public let schemaScope: FrameworkVersionScope
    public let blockers: [String]
    public var permitsAutomaticFilterRewrite: Bool { false }
    public init(framework: InjectionFrameworkKind, packageIdentifier: String?, packageVersion: String?,
                binaryVersion: String? = nil, runtimeVersion: String? = nil,
                trust: FrameworkVersionTrust, schemaScope: FrameworkVersionScope = .documentationUnpinned,
                blockers: [String]) {
        self.framework = framework; self.packageIdentifier = packageIdentifier; self.packageVersion = packageVersion
        self.binaryVersion = binaryVersion; self.runtimeVersion = runtimeVersion; self.trust = trust
        self.schemaScope = schemaScope; self.blockers = blockers
    }
}

public enum EnvironmentAdaptationState: String, Codable, Sendable { case observed, documentedBaseline, unverified, conflicting }
public enum BootstrapFamily: String, Codable, Sendable { case rootful, procursusRootless, rootHide, unknown }
public enum PackageManagerKind: String, Codable, Sendable { case dpkg, unknown }
public struct EnvironmentAdaptationProfile: Codable, Equatable, Sendable {
    public let bootstrapFamily: BootstrapFamily
    public let packageManager: PackageManagerKind
    public let jailbreakRoot: String?
    public let rootSource: String
    public let platformCompatibility: EnvironmentAdaptationState
    public let pathCompatibility: EnvironmentAdaptationState
    public let frameworkCompatibility: EnvironmentAdaptationState
    public let notes: [String]
    public init(bootstrapFamily: BootstrapFamily, packageManager: PackageManagerKind, jailbreakRoot: String?,
                rootSource: String, platformCompatibility: EnvironmentAdaptationState,
                pathCompatibility: EnvironmentAdaptationState, frameworkCompatibility: EnvironmentAdaptationState,
                notes: [String] = []) {
        self.bootstrapFamily = bootstrapFamily; self.packageManager = packageManager; self.jailbreakRoot = jailbreakRoot
        self.rootSource = rootSource; self.platformCompatibility = platformCompatibility
        self.pathCompatibility = pathCompatibility; self.frameworkCompatibility = frameworkCompatibility; self.notes = notes
    }
}

public enum DeploymentPathAssessmentState: String, Codable, Sendable { case candidate, blocked, unknown }
public struct DeploymentPathCapability: Codable, Equatable, Sendable {
    public let path: String
    public let exists: Bool
    public let isSymbolicLink: Bool
    public let isDirectory: Bool
    public let currentProcessWritable: Bool?
    public let assessment: DeploymentPathAssessmentState
    public let reason: String
    public init(path: String, exists: Bool, isSymbolicLink: Bool, isDirectory: Bool,
                currentProcessWritable: Bool?, assessment: DeploymentPathAssessmentState, reason: String) {
        self.path = path; self.exists = exists; self.isSymbolicLink = isSymbolicLink; self.isDirectory = isDirectory
        self.currentProcessWritable = currentProcessWritable; self.assessment = assessment; self.reason = reason
    }
}
public struct DeploymentCapabilityProfile: Codable, Equatable, Sendable {
    public let paths: [DeploymentPathCapability]
    public let elevatedWriteCapability: FrameworkCapabilityState
    public let notes: [String]
    public init(paths: [DeploymentPathCapability] = [],
                elevatedWriteCapability: FrameworkCapabilityState = .unknown, notes: [String] = []) {
        self.paths = paths
        self.elevatedWriteCapability = elevatedWriteCapability; self.notes = notes
    }
}

public struct EnvironmentInjectionProfile: Codable, Equatable, Sendable {
    public let platform: PlatformEnvironmentIdentity
    public let environment: DeviceEnvironmentSnapshot
    public let framework: InjectionFrameworkSnapshot
    public let paths: InjectionPathSnapshot
    public let gate: EnvironmentGateDecision
    public let filterCapabilities: FilterCapabilityProfile
    public let frameworkVersionAssessment: FrameworkVersionAssessment
    public let adaptation: EnvironmentAdaptationProfile
    public let deploymentCapabilities: DeploymentCapabilityProfile
    public let capturedAt: Date
    public init(platform: PlatformEnvironmentIdentity, environment: DeviceEnvironmentSnapshot, framework: InjectionFrameworkSnapshot, paths: InjectionPathSnapshot,
                gate: EnvironmentGateDecision, filterCapabilities: FilterCapabilityProfile? = nil,
                frameworkVersionAssessment: FrameworkVersionAssessment? = nil,
                adaptation: EnvironmentAdaptationProfile? = nil,
                deploymentCapabilities: DeploymentCapabilityProfile = .init(), capturedAt: Date = .now) {
        self.platform = platform; self.environment = environment; self.framework = framework; self.paths = paths; self.gate = gate
        self.filterCapabilities = filterCapabilities ?? .init(framework: framework.framework, filterPlistCapability: framework.capabilities.filterPlists)
        self.frameworkVersionAssessment = frameworkVersionAssessment ?? .init(framework: framework.framework,
            packageIdentifier: framework.packageIdentifier, packageVersion: framework.version,
            trust: framework.version == nil ? .unavailable : .packageMetadataOnly,
            blockers: framework.version == nil ? ["没有框架版本证据。"] : ["只有 dpkg 包版本，不能证明当前二进制或运行时版本。"])
        self.adaptation = adaptation ?? .init(bootstrapFamily: .unknown, packageManager: .unknown,
            jailbreakRoot: environment.jailbreakRoot, rootSource: environment.rootSource,
            platformCompatibility: .unverified, pathCompatibility: .unverified,
            frameworkCompatibility: .unverified, notes: ["未提供适配注册表结果。"])
        self.deploymentCapabilities = deploymentCapabilities
        self.capturedAt = capturedAt
    }
}
