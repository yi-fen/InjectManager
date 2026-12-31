import Foundation

/// Application-level E7 workflow. Adapters are read-only; E7 returns a profile and never deploys.
public struct EnvironmentProfileService: EnvironmentProfileProviding, DeviceEnvironmentSnapshotProviding, ManagedPackageEnvironmentAdmissionProviding, Sendable {
    private let environmentDetector: any DeviceEnvironmentDetecting
    private let frameworkDetector: any InjectionFrameworkDetecting
    private let pathDetector: any InjectionPathDetecting
    private let gatePolicy: EnvironmentGatePolicy
    private let filterCapabilityRegistry: FrameworkFilterCapabilityRegistry
    private let platformIdentityProvider: any PlatformEnvironmentIdentifying
    private let deploymentCapabilityDetector: any DeploymentCapabilityDetecting
    private let versionAssessmentPolicy: FrameworkVersionAssessmentPolicy
    private let adaptationRegistry: EnvironmentAdaptationRegistry
    private let publisher: BusinessDataRepositoryPublisherAdapter?

    public init(environmentDetector: any DeviceEnvironmentDetecting,
                frameworkDetector: any InjectionFrameworkDetecting,
                pathDetector: any InjectionPathDetecting,
                gatePolicy: EnvironmentGatePolicy = .init(),
                filterCapabilityRegistry: FrameworkFilterCapabilityRegistry = .init(),
                platformIdentityProvider: any PlatformEnvironmentIdentifying,
                deploymentCapabilityDetector: any DeploymentCapabilityDetecting = ReadOnlyDeploymentCapabilityProbe(),
                versionAssessmentPolicy: FrameworkVersionAssessmentPolicy = .init(),
                adaptationRegistry: EnvironmentAdaptationRegistry = .init(),
                publisher: BusinessDataRepositoryPublisherAdapter? = nil) {
        self.environmentDetector = environmentDetector; self.frameworkDetector = frameworkDetector
        self.pathDetector = pathDetector; self.gatePolicy = gatePolicy; self.filterCapabilityRegistry = filterCapabilityRegistry
        self.platformIdentityProvider = platformIdentityProvider
        self.deploymentCapabilityDetector = deploymentCapabilityDetector
        self.versionAssessmentPolicy = versionAssessmentPolicy
        self.adaptationRegistry = adaptationRegistry
        self.publisher = publisher
    }

    public func deviceEnvironmentSnapshot() async -> DeviceEnvironmentSnapshot {
        await environmentDetector.detect()
    }

    public func profile() async -> EnvironmentInjectionProfile {
        let environment = await environmentDetector.detect()
        let framework = await frameworkDetector.detect(in: environment)
        let paths = await pathDetector.detectPaths(in: environment, framework: framework)
        let gate = gatePolicy.evaluate(environment: environment, framework: framework, paths: paths)
        let platform = platformIdentityProvider.identifyPlatform()
        let filter = filterCapabilityRegistry.profile(for: framework.framework, version: framework.version,
                                                       observedFilterCapability: framework.capabilities.filterPlists)
        let versionAssessment = versionAssessmentPolicy.assess(framework)
        let adaptation = adaptationRegistry.profile(environment: environment, framework: framework, paths: paths, platform: platform)
        let deployment = await deploymentCapabilityDetector.assess(paths: paths)
        return .init(platform: platform, environment: environment, framework: framework, paths: paths, gate: gate,
                     filterCapabilities: filter, frameworkVersionAssessment: versionAssessment,
                     adaptation: adaptation, deploymentCapabilities: deployment)
    }

    /// Explicit E7 snapshot publication. The environment profile remains E7-owned and is
    /// published only after the complete read-only detection/assessment pass has finished.
    public func profileAndPublish() async throws -> EnvironmentInjectionProfile {
        let value = await profile()
        if let publisher {
            let revision = UInt64(max(1, value.capturedAt.timeIntervalSince1970 * 1_000))
            try await publisher.publish(kind: .environmentProfile, entityID: "current",
                revision: revision, value: value, sourceRecordIDs: [],
                correlationID: "e7-profile-\(revision)", updatedAt: value.capturedAt)
            try await publisher.publish(kind: .injectionFramework, entityID: "current",
                revision: revision, value: value.framework, sourceRecordIDs: [],
                correlationID: "e7-framework-\(revision)", updatedAt: value.capturedAt)
        }
        return value
    }

    public func managedPackageInstallationAdmission() async -> ManagedPackageEnvironmentAdmission {
        let current = await profile()
        guard current.gate.deploymentPreflight == .candidate,
              current.gate.analysis == .allowed,
              current.environment.environment != .unknown && !current.environment.hasConflict else {
            return .blocked(current.gate.reasons.isEmpty ? ["E7 环境/部署预检尚未达到 candidate。"] : current.gate.reasons)
        }
        return .allowed
    }
}
