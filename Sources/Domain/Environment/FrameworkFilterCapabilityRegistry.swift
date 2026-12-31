import Foundation

/// Version-aware schema knowledge consumed by E5. E7 reports what is documented;
/// it does not synthesize, rewrite, or deploy Filter plists.
public struct FrameworkFilterCapabilityRegistry: Sendable {
    public init() {}

    public func profile(for framework: InjectionFrameworkKind, version: String? = nil,
                        observedFilterCapability: FrameworkCapabilityState = .unknown) -> FilterCapabilityProfile {
        let documented: Set<FilterDimension>
        let assumed: Set<FilterDimension>
        let unknown: Set<FilterDimension>
        let flags: [String]
        let modeAny: Bool
        let sources: [String]
        let notes: [String]

        switch framework {
        case .cydiaSubstrate:
            documented = [.bundles, .classes, .executables, .coreFoundationVersion, .mode]
            assumed = []; unknown = []; flags = []; modeAny = true
            sources = ["Cydia Substrate Darwin Deployment documentation", "Theos packaging/filter documentation"]
            notes = ["完整 Filter 维度有文档依据；当前阶段自动改写仍严格限制为 Bundles-only，混合谓词拒绝处理。"]
        case .elleKit:
            documented = [.bundles, .classes, .executables, .coreFoundationVersion]
            assumed = []; unknown = [.mode]; flags = ["UnloadAfter", "IsTweakManager"]; modeAny = false
            sources = ["ElleKit upstream repository README and filter format documentation"]
            notes = ["当前阶段只使用已记录的 Bundles allowlist；不假设 ElleKit 支持 Substrate Mode 语义。"]
        case .substitute:
            documented = []; assumed = [.bundles, .classes, .executables]; unknown = [.coreFoundationVersion, .mode]
            flags = []; modeAny = false
            sources = ["Build50 historical F5 framework policy", "Substitute upstream source review"]
            notes = ["可识别常见 Filter 维度，但当前缺少足够的版本化语义证据；不自动改写现有 Filter。"]
        case .libhooker:
            documented = []; assumed = []; unknown = Set(FilterDimension.allCases)
            flags = []; modeAny = false
            sources = ["No sufficiently verified current libhooker filter-schema contract"]
            notes = ["libhooker 不启用自动 Filter 改写，保持 fail-closed。"]
        case .unknown:
            documented = []; assumed = []; unknown = Set(FilterDimension.allCases); flags = []; modeAny = false
            sources = []; notes = ["未知框架：不推断 Filter 字段，不生成框架特定规则。"]
        }

        let dimensionRecords = FilterDimension.allCases.map { dimension -> FilterDimensionSupport in
            let capability: FilterDimensionCapability = documented.contains(dimension) ? .documented :
                (assumed.contains(dimension) ? .compatibilityAssumed : (unknown.contains(dimension) ? .unknown : .unsupported))
            return .init(dimension: dimension, capability: capability)
        }
        let verified: FilterSchemaVerification = framework == .unknown ? .unknown : (observedFilterCapability == .supported ? .deviceVerified : .documented)
        return .init(framework: framework,
                     schemaIdentifier: "injectmanager.filter.\(framework.rawValue).v1" + (version.map { ".\($0)" } ?? ""),
                     filterPlistCapability: observedFilterCapability, dimensions: dimensionRecords,
                     topLevelFlags: flags, supportsModeAny: modeAny, schemaVerification: verified,
                     mayRewriteExistingFilter: [.elleKit, .cydiaSubstrate].contains(framework),
                     unsupportedKeys: ["Methods", "Selectors", "Ivars", "Properties"],
                     evidenceSources: sources, notes: notes + ["当前阶段仅静态改写 Filter.Bundles；目标 APP 完全退出并重新启动后生效，不使用运行时拦截。"])
    }
}
