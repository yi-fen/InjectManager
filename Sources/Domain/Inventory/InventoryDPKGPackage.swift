import Foundation

public enum DPKGPackageDesiredAction: String, Codable, Sendable { case unknown, install, hold, deinstall, purge }
public enum DPKGPackageErrorFlag: String, Codable, Sendable { case ok, reinstallRequired = "reinstreq", unknown }

public enum DPKGPackageCurrentState: String, Codable, Sendable {
    case notInstalled = "not-installed"
    case configFiles = "config-files"
    case halfInstalled = "half-installed"
    case unpacked
    case halfConfigured = "half-configured"
    case triggersAwaited = "triggers-awaited"
    case triggersPending = "triggers-pending"
    case installed
    case unknown

    public var isFullyInstalled: Bool { self == .installed }
    public var needsAttention: Bool { self != .installed && self != .notInstalled && self != .configFiles }
}

/// Complete local Debian package inventory, distinct from the plugin/component inventory.
/// It is discovered from dpkg status metadata and is read-only to E9.
public struct InventoryDPKGPackage: Identifiable, Codable, Equatable, Sendable {
    public var id: String { "\(packageDatabaseRoot)|\(packageIdentifier.lowercased())|\(architecture.lowercased())" }
    public let packageIdentifier: String
    public let displayName: String
    public let version: String?
    public let architecture: String
    public let status: String
    public let desiredAction: DPKGPackageDesiredAction
    public let errorFlag: DPKGPackageErrorFlag
    public let currentState: DPKGPackageCurrentState
    public let section: String?
    public let priority: String?
    public let essential: Bool
    public let maintainer: String?
    public let author: String?
    public let description: String?
    public let homepage: String?
    public let source: String?
    public let installedSize: Int64?
    public let packageDatabaseRoot: String

    public init(packageIdentifier: String, displayName: String, version: String?, architecture: String, status: String,
                currentState: DPKGPackageCurrentState, desiredAction: DPKGPackageDesiredAction = .unknown,
                errorFlag: DPKGPackageErrorFlag = .unknown, section: String? = nil, priority: String? = nil,
                essential: Bool = false, maintainer: String? = nil, author: String? = nil,
                description: String? = nil, homepage: String? = nil, source: String? = nil,
                installedSize: Int64? = nil, packageDatabaseRoot: String) {
        self.packageIdentifier = packageIdentifier; self.displayName = displayName; self.version = version
        self.architecture = architecture; self.status = status; self.currentState = currentState
        self.desiredAction = desiredAction; self.errorFlag = errorFlag
        self.section = section; self.priority = priority; self.essential = essential
        self.maintainer = maintainer; self.author = author; self.description = description
        self.homepage = homepage; self.source = source; self.installedSize = installedSize
        self.packageDatabaseRoot = packageDatabaseRoot
    }
}
