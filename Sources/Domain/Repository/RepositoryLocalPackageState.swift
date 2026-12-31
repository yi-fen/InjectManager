import Foundation

/// Local package state is a read-only projection of E8 inventory facts.
/// It never grants ownership and never starts install/update/uninstall operations.
public enum RepositoryLocalPackageStatus: Codable, Equatable, Sendable {
    case notInstalled
    case inventoryUnavailable
    case installed(owner: InventoryPackageKind, installedVersion: String?, rawStatus: String?)
    case updateAvailable(owner: InventoryPackageKind, installedVersion: String, remoteVersion: String)
    case updateHeld(installedVersion: String, remoteVersion: String)
    case remoteOlder(owner: InventoryPackageKind, installedVersion: String, remoteVersion: String)
    case architectureMismatch(localArchitectures: [String])
    case ambiguous(matchCount: Int)
    case needsAttention(reason: String)

    public var title: String {
        switch self {
        case .notInstalled: return "未安装"
        case .inventoryUnavailable: return "本机库存尚未扫描"
        case .installed(let owner, _, _): return owner == .managedPackage ? "Managed 已安装" : "已安装"
        case .updateAvailable: return "有更新"
        case .updateHeld: return "有更新 · 本机 Hold"
        case .remoteOlder: return "远端版本较旧"
        case .architectureMismatch: return "架构不匹配"
        case .ambiguous: return "本机归属不唯一"
        case .needsAttention: return "本机状态需复核"
        }
    }

    public var detail: String {
        switch self {
        case .notInstalled:
            return "E8 的完整 DPKG 库存中未发现该 Package ID。Managed Package 使用独立身份；没有 Debian ID 证据时不会推断其安装状态。"
        case .inventoryUnavailable:
            return "尚无可信的完整 DPKG 库存快照，不能将本机状态判定为未安装。"
        case .installed(_, let version, let raw):
            return "本机版本：\(version ?? "未知")" + (raw.map { " · 状态：\($0)" } ?? "")
        case .updateAvailable(_, let installed, let remote): return "本机版本：\(installed) · 当前来源版本：\(remote)"
        case .updateHeld(let installed, let remote): return "本机版本：\(installed) · 当前来源版本：\(remote) · DPKG Desired-Action 为 hold，Hold 状态下不应自动执行更新。"
        case .remoteOlder(_, let installed, let remote): return "本机版本：\(installed) · 当前来源版本：\(remote)"
        case .architectureMismatch(let values): return "本机架构：\(values.joined(separator: ", "))"
        case .ambiguous(let count): return "发现 \(count) 条相同 Package ID/架构的本机归属记录，拒绝自动选择。"
        case .needsAttention(let reason): return reason
        }
    }
}

public struct RepositoryLocalPluginDetail: Codable, Equatable, Sendable, Identifiable {
    public var id: String { identifier }
    public let identifier: String
    public let displayName: String
    public let version: String?
    public let managedPackageIdentifier: String?
    public let componentPaths: [String]
    public let associatedBundleIdentifiers: [String]
    public let extendedAssociatedBundleIdentifiers: [String]
    public init(plugin: InventoryPlugin) {
        identifier = plugin.identifier; displayName = plugin.displayName; version = plugin.version
        managedPackageIdentifier = plugin.managedPackageIdentifier
        componentPaths = plugin.components.map(\.path).sorted()
        associatedBundleIdentifiers = plugin.associatedBundleIdentifiers.sorted()
        extendedAssociatedBundleIdentifiers = plugin.extendedAssociatedBundleIdentifiers.sorted()
    }
}

public struct RepositoryLocalPackageAssociation: Codable, Equatable, Sendable {
    public let packageIdentifier: String
    public let repositoryID: UUID
    public let remoteVersion: String
    public let remoteArchitecture: String
    public let status: RepositoryLocalPackageStatus
    public let matchedPluginIdentifiers: [String]
    public let associatedBundleIdentifiers: [String]
    public let managedPackageIdentifiers: [String]
    public let matchedPlugins: [RepositoryLocalPluginDetail]
    public let componentPaths: [String]
    public let applicationIdentifiers: [String]

    public init(packageIdentifier: String, repositoryID: UUID, remoteVersion: String, remoteArchitecture: String,
                status: RepositoryLocalPackageStatus, matchedPluginIdentifiers: [String] = [],
                associatedBundleIdentifiers: [String] = [], managedPackageIdentifiers: [String] = [],
                matchedPlugins: [RepositoryLocalPluginDetail] = [], componentPaths: [String] = [], applicationIdentifiers: [String] = []) {
        self.packageIdentifier = packageIdentifier; self.repositoryID = repositoryID
        self.remoteVersion = remoteVersion; self.remoteArchitecture = remoteArchitecture
        self.status = status; self.matchedPluginIdentifiers = matchedPluginIdentifiers
        self.associatedBundleIdentifiers = associatedBundleIdentifiers
        self.managedPackageIdentifiers = managedPackageIdentifiers
        self.matchedPlugins = matchedPlugins; self.componentPaths = componentPaths
        self.applicationIdentifiers = applicationIdentifiers
    }
}
