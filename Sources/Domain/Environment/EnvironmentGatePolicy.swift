import Foundation

/// Pure domain policy: E7 describes whether evidence is sufficient; it never writes files or grants privilege.
public struct EnvironmentGatePolicy: Sendable {
    public init() {}

    public func evaluate(environment: DeviceEnvironmentSnapshot, framework: InjectionFrameworkSnapshot,
                         paths: InjectionPathSnapshot) -> EnvironmentGateDecision {
        var reasons: [String] = []
        let trustedEnvironment = environment.environment != .unknown && !environment.hasConflict &&
            environment.jailbreakRoot?.hasPrefix("/") == true
        let frameworkReady = framework.installationState == .installed && framework.framework != .unknown && framework.conflicts.isEmpty
        let primaryPath = paths.records.first { record in
            record.role == .primaryInjectionDirectory && record.exists && !record.isSymbolicLink &&
                (record.confidence == .verified || record.confidence == .strong)
        }

        let analysis: EnvironmentGateState = trustedEnvironment ? .allowed : .blocked
        if !trustedEnvironment { reasons.append("越狱环境或 Bootstrap 根目录未得到唯一、交叉验证的确认。") }

        let filterState: EnvironmentGateState
        if !trustedEnvironment || !frameworkReady {
            filterState = .blocked
            if !frameworkReady { reasons.append("注入框架身份未确认、未安装或存在冲突。") }
        } else {
            switch framework.capabilities.filterPlists {
            case .supported: filterState = .allowed
            case .unsupported: filterState = .blocked; reasons.append("当前注入框架明确不支持所需 Filter Plist 能力。")
            case .unknown: filterState = .requiresReview; reasons.append("Filter Plist 能力尚未在当前框架版本/设备上验证。")
            }
        }

        let deployment: DeploymentPreflightState
        if !trustedEnvironment || !frameworkReady {
            deployment = .blocked
        } else if primaryPath == nil {
            deployment = .unknown
            reasons.append("没有发现已验证的非符号链接主注入目录；不生成部署目标。")
        } else {
            deployment = .candidate
            reasons.append("部署路径目前只有只读预检证据；实际执行前仍须由共享 Persona99 Execution Core 独立验证目标路径、对象身份和操作条件。")
        }
        return .init(analysis: analysis, filterConfiguration: filterState, deploymentPreflight: deployment,
                     reasons: reasons)
    }
}
