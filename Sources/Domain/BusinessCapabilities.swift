import Foundation

/// Fixed business capability registry. E1-E9 are responsibility labels, not nine services/processes.
public enum BusinessCapability: String, CaseIterable, Codable, Sendable {
    case inputProcessing = "E1"
    case debConversion = "E2"
    case pluginAnalysis = "E3"
    case applicationAnalysis = "E4"
    case compatibilityConfiguration = "E5"
    case packageInstallationDeployment = "E6"
    case environmentInjectionFramework = "E7"
    case inventoryAssociation = "E8"
    case repositoryUpdates = "E9"
}

public struct CapabilityDescriptor: Codable, Equatable, Sendable {
    public let capability: BusinessCapability
    public let formalName: String
    public let layer: String
    public let readiness: Readiness
    public let usesBinaryIntelligenceCore: Bool
    public enum Readiness: String, Codable, Sendable { case scaffolded, partiallyImplemented, unavailable }
}

public enum CapabilityRegistry {
    public static let descriptors: [CapabilityDescriptor] = [
        .init(capability: .inputProcessing, formalName: "Input Processing", layer: "Application + Domain + Infrastructure", readiness: .partiallyImplemented, usesBinaryIntelligenceCore: true),
        .init(capability: .debConversion, formalName: "DEB Conversion", layer: "Domain + Application + Infrastructure", readiness: .partiallyImplemented, usesBinaryIntelligenceCore: true),
        .init(capability: .pluginAnalysis, formalName: "Plugin Analysis", layer: "Domain + Application + Infrastructure", readiness: .scaffolded, usesBinaryIntelligenceCore: true),
        .init(capability: .applicationAnalysis, formalName: "Application Analysis", layer: "Domain + Application + Infrastructure", readiness: .scaffolded, usesBinaryIntelligenceCore: true),
        .init(capability: .compatibilityConfiguration, formalName: "Compatibility Matching & Configuration", layer: "Domain + Application + Infrastructure", readiness: .scaffolded, usesBinaryIntelligenceCore: false),
        .init(capability: .packageInstallationDeployment, formalName: "Package Installation & Deployment", layer: "Domain + Application + Infrastructure", readiness: .partiallyImplemented, usesBinaryIntelligenceCore: false),
        .init(capability: .environmentInjectionFramework, formalName: "Environment & Injection Framework", layer: "Domain + Application + Infrastructure", readiness: .partiallyImplemented, usesBinaryIntelligenceCore: false),
        .init(capability: .inventoryAssociation, formalName: "Inventory & Association Management", layer: "Domain + Application + Infrastructure", readiness: .partiallyImplemented, usesBinaryIntelligenceCore: true),
        .init(capability: .repositoryUpdates, formalName: "Repository & Update Management", layer: "Domain + Application + Infrastructure", readiness: .partiallyImplemented, usesBinaryIntelligenceCore: false)
    ]
}
