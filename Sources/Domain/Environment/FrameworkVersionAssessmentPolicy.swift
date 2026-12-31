import Foundation

/// Separates package metadata from binary identity and runtime evidence.
/// Documentation-only schemas intentionally have no invented release interval.
public struct FrameworkVersionAssessmentPolicy: Sendable {
    public init() {}
    public func assess(_ framework: InjectionFrameworkSnapshot) -> FrameworkVersionAssessment {
        guard framework.framework != .unknown else {
            return .init(framework: .unknown, packageIdentifier: nil, packageVersion: nil, trust: .unavailable,
                         blockers: ["框架身份未知，无法进行版本能力评估。"])
        }
        guard let version = framework.version, !version.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .init(framework: framework.framework, packageIdentifier: framework.packageIdentifier,
                         packageVersion: nil, trust: .unavailable,
                         blockers: ["未取得可靠的框架版本证据。", "不得从文件名、兼容别名或 API 名称推断版本。"])
        }
        return .init(framework: framework.framework, packageIdentifier: framework.packageIdentifier,
                     packageVersion: version, trust: .packageMetadataOnly,
                     schemaScope: .documentationUnpinned,
                     blockers: ["版本来自 dpkg Status，仅代表已安装包元数据。",
                                "缺少与 SHA-256 绑定的 Mach-O 版本证据。",
                                "缺少目标进程运行时版本证据。",
                                "上游 Filter Schema 没有可核验的版本适用区间；禁止自动改写原 Filter。"])
    }
}
