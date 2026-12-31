import Foundation

public protocol DeviceEnvironmentDetecting: Sendable { func detect() async -> DeviceEnvironmentSnapshot }
public protocol InjectionFrameworkDetecting: Sendable { func detect(in environment: DeviceEnvironmentSnapshot) async -> InjectionFrameworkSnapshot }
public protocol InjectionPathDetecting: Sendable {
    func detectPaths(in environment: DeviceEnvironmentSnapshot, framework: InjectionFrameworkSnapshot) async -> InjectionPathSnapshot
}
public protocol EnvironmentProfileProviding: Sendable { func profile() async -> EnvironmentInjectionProfile }
public protocol DeviceEnvironmentSnapshotProviding: Sendable { func deviceEnvironmentSnapshot() async -> DeviceEnvironmentSnapshot }

public protocol PlatformEnvironmentIdentifying: Sendable { func identifyPlatform() -> PlatformEnvironmentIdentity }

public protocol DeploymentCapabilityDetecting: Sendable {
    func assess(paths: InjectionPathSnapshot) async -> DeploymentCapabilityProfile
}


public enum ManagedPackageEnvironmentAdmission: Sendable, Equatable {
    case allowed
    case blocked([String])
}
public protocol ManagedPackageEnvironmentAdmissionProviding: Sendable {
    func managedPackageInstallationAdmission() async -> ManagedPackageEnvironmentAdmission
}
