import Foundation

/// Conservative compatibility matrix. It reports observed layout families and documented
/// baselines, but does not claim device compatibility without a matching device contract.
public struct EnvironmentAdaptationRegistry: Sendable {
    public init() {}
    public func profile(environment: DeviceEnvironmentSnapshot, framework: InjectionFrameworkSnapshot,
                        paths: InjectionPathSnapshot, platform: PlatformEnvironmentIdentity) -> EnvironmentAdaptationProfile {
        let family: BootstrapFamily
        switch environment.environment {
        case .rootful: family = .rootful
        case .rootless: family = .procursusRootless
        case .rootHide: family = .rootHide
        case .unknown: family = .unknown
        }
        let trusted = environment.environment != .unknown && !environment.hasConflict && environment.jailbreakRoot != nil
        let primary = paths.records.contains { $0.role == .primaryInjectionDirectory && $0.exists && !$0.isSymbolicLink && ($0.confidence == .verified || $0.confidence == .strong) }
        let frameworkKnown = framework.framework != .unknown && framework.installationState == .installed && framework.conflicts.isEmpty
        let packageManagerObserved = environment.evidence.contains { $0.identifier.contains(".dpkg") && $0.strength != .insufficient && $0.strength != .conflicting }
        var notes: [String] = []
        if platform.platform != "iOS" { notes.append("当前平台不是 iOS；越狱注入适配合同不适用或未验证。") }
        if platform.osMajorVersion == nil { notes.append("未取得结构化 OS 版本号。") }
        if !trusted { notes.append("越狱环境身份或根路径未得到唯一确认。") }
        if !frameworkKnown { notes.append("注入框架身份未确认。") }
        if !primary { notes.append("没有可验证的非符号链接主注入目录。") }
        notes.append("当前矩阵仅记录环境族与已观察路径；不代表已完成该 iOS/Bootstrap/框架版本组合的真机兼容验证。")
        return .init(bootstrapFamily: family, packageManager: packageManagerObserved ? .dpkg : .unknown,
                     jailbreakRoot: environment.jailbreakRoot, rootSource: environment.rootSource,
                     platformCompatibility: .unverified,
                     pathCompatibility: primary ? .observed : .unverified,
                     frameworkCompatibility: frameworkKnown ? .documentedBaseline : .unverified,
                     notes: notes)
    }
}
