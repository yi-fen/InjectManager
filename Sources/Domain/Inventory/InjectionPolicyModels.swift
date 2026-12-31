import Foundation

/// Persisted management intent. It does not claim that a loader has consumed or deployed it.
public struct InventoryInjectionPolicy: Codable, Equatable, Sendable {
    public var globalEnabledByPlugin: [String: Bool]
    /// Key format: lowercased bundle identifier + U+001F + lowercased plugin identifier.
    public var appOverrides: [String: Bool]
    public init(globalEnabledByPlugin: [String: Bool] = [:], appOverrides: [String: Bool] = [:]) {
        self.globalEnabledByPlugin = globalEnabledByPlugin
        self.appOverrides = appOverrides
    }
    public func globalEnabled(pluginIdentifier: String) -> Bool {
        globalEnabledByPlugin[pluginIdentifier.lowercased()] ?? true
    }
    public func appOverride(pluginIdentifier: String, bundleIdentifier: String) -> Bool? {
        appOverrides[Self.key(pluginIdentifier: pluginIdentifier, bundleIdentifier: bundleIdentifier)]
    }
    public func effectiveEnabled(pluginIdentifier: String, bundleIdentifier: String) -> Bool {
        // The Package/global gate is authoritative. APP × Plugin may further disable
        // a target, but an APP-level allow can never bypass a disabled Package.
        globalEnabled(pluginIdentifier: pluginIdentifier) &&
            (appOverride(pluginIdentifier: pluginIdentifier, bundleIdentifier: bundleIdentifier) ?? true)
    }
    public static func key(pluginIdentifier: String, bundleIdentifier: String) -> String {
        bundleIdentifier.lowercased() + "\u{1f}" + pluginIdentifier.lowercased()
    }
}

public enum InjectionConfigurationError: Error, LocalizedError, Equatable {
    case pluginNotFound(String), applicationNotFound(String), unknownPluginNotManageable(String), nativeAssociationImmutable(String)
    public var errorDescription: String? {
        switch self {
        case .pluginNotFound(let id): return "找不到插件：\(id)"
        case .applicationNotFound(let id): return "目标 APP 尚未进入应用库存：\(id)"
        case .unknownPluginNotManageable(let id): return "Unknown 插件没有可信安装归属，不能修改注入配置：\(id)"
        case .nativeAssociationImmutable(let id): return "原生关联不可修改：\(id)"
        }
    }
}
