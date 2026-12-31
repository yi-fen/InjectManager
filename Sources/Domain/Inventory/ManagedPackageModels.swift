import Foundation

/// Provenance describes the accepted input route; it never grants ownership by itself.
public enum ManagedPackageInputFormat: String, Codable, Sendable {
    case dylib, pluginArchive, incompletePluginDEB, completePluginDEBFallback, convertedPluginDEBFallback
}

public enum ManagedPackageInventoryState: String, Codable, Sendable {
    case installed, modified, partiallyMissing, needsReconciliation, uninstalled
}

public struct ManagedPackageManifestComponent: Codable, Equatable, Sendable, Identifiable {
    public var id: String { destinationPath }
    public let pluginIdentifier: String
    public let sourceRelativePath: String
    public let destinationPath: String
    public let componentKind: String
    public let sha256: String
    public init(pluginIdentifier: String, sourceRelativePath: String, destinationPath: String, componentKind: String, sha256: String) {
        self.pluginIdentifier = pluginIdentifier
        self.sourceRelativePath = sourceRelativePath
        self.destinationPath = destinationPath
        self.componentKind = componentKind
        self.sha256 = sha256.lowercased()
    }
}

/// Prepared installation intent. Its existence is not evidence that installation occurred.
public struct ManagedPackageManifest: Codable, Equatable, Sendable, Identifiable {
    public var id: String { manifestIdentifier }
    public let manifestIdentifier: String
    public let managedPackageIdentifier: String
    public let inputFormat: ManagedPackageInputFormat
    public let originalFileName: String?
    public let originalInputSHA256: String?
    /// Immutable E1 batch authority from which this E6 deployment was prepared.
    public let sourceE1BatchIdentifier: String?
    public let sourceE1AnalysisDigest: String?
    public let pluginIdentifiers: [String]
    /// Native Filter.Bundles evidence carried into E8 as read-only native associations.
    public let associatedBundleIdentifiers: [String]
    public let components: [ManagedPackageManifestComponent]
    public let pluginIdentityDescriptors: [ManagedPluginIdentityDescriptor]
    public let createdAt: Date
    public init(manifestIdentifier: String = UUID().uuidString, managedPackageIdentifier: String,
                inputFormat: ManagedPackageInputFormat, originalFileName: String? = nil,
                originalInputSHA256: String? = nil, sourceE1BatchIdentifier: String? = nil, sourceE1AnalysisDigest: String? = nil,
                pluginIdentifiers: [String],
                associatedBundleIdentifiers: [String] = [], components: [ManagedPackageManifestComponent],
                pluginIdentityDescriptors: [ManagedPluginIdentityDescriptor] = [], createdAt: Date = .now) {
        self.manifestIdentifier = manifestIdentifier
        self.managedPackageIdentifier = managedPackageIdentifier
        self.inputFormat = inputFormat
        self.originalFileName = originalFileName
        self.originalInputSHA256 = originalInputSHA256?.lowercased()
        self.sourceE1BatchIdentifier = sourceE1BatchIdentifier
        self.sourceE1AnalysisDigest = sourceE1AnalysisDigest?.lowercased()
        self.pluginIdentifiers = Array(Set(pluginIdentifiers)).sorted()
        self.associatedBundleIdentifiers = Array(Set(associatedBundleIdentifiers.map { $0.lowercased() })).sorted()
        self.components = components
        self.pluginIdentityDescriptors = pluginIdentityDescriptors.sorted { $0.pluginIdentifier < $1.pluginIdentifier }
        self.createdAt = createdAt
    }
    private enum CodingKeys: String, CodingKey {
        case manifestIdentifier, managedPackageIdentifier, inputFormat, originalFileName, originalInputSHA256, sourceE1BatchIdentifier, sourceE1AnalysisDigest
        case pluginIdentifiers, associatedBundleIdentifiers, components, pluginIdentityDescriptors, createdAt
    }
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        manifestIdentifier = try values.decode(String.self, forKey: .manifestIdentifier)
        managedPackageIdentifier = try values.decode(String.self, forKey: .managedPackageIdentifier)
        inputFormat = try values.decode(ManagedPackageInputFormat.self, forKey: .inputFormat)
        originalFileName = try values.decodeIfPresent(String.self, forKey: .originalFileName)
        originalInputSHA256 = try values.decodeIfPresent(String.self, forKey: .originalInputSHA256)
        sourceE1BatchIdentifier = try values.decodeIfPresent(String.self, forKey: .sourceE1BatchIdentifier)
        sourceE1AnalysisDigest = try values.decodeIfPresent(String.self, forKey: .sourceE1AnalysisDigest)
        pluginIdentifiers = (try values.decodeIfPresent([String].self, forKey: .pluginIdentifiers) ?? []).sorted()
        associatedBundleIdentifiers = (try values.decodeIfPresent([String].self, forKey: .associatedBundleIdentifiers) ?? []).sorted()
        components = try values.decode([ManagedPackageManifestComponent].self, forKey: .components)
        pluginIdentityDescriptors = (try values.decodeIfPresent([ManagedPluginIdentityDescriptor].self, forKey: .pluginIdentityDescriptors) ?? []).sorted { $0.pluginIdentifier < $1.pluginIdentifier }
        createdAt = try values.decodeIfPresent(Date.self, forKey: .createdAt) ?? .distantPast
    }
}

/// Receipt is produced only after E6 has verified the deployed artifacts. A manifest alone never establishes ownership.
public struct ManagedInstallReceipt: Codable, Equatable, Sendable, Identifiable {
    public var id: String { receiptIdentifier }
    public let receiptIdentifier: String
    public let manifestIdentifier: String
    public let transactionIdentifier: String
    public let verifiedArtifactSHA256: [String: String]
    public let installedAt: Date
    public let isDeploymentVerified: Bool
    /// Full E6 receipt is retained so later lifecycle operations can perform verified rollback.
    public let deploymentReceipt: E6DeploymentReceipt?
    public let identitySnapshotSHA256: String?
    public init(receiptIdentifier: String = UUID().uuidString, manifestIdentifier: String,
                transactionIdentifier: String, verifiedArtifactSHA256: [String: String],
                installedAt: Date = .now, isDeploymentVerified: Bool, deploymentReceipt: E6DeploymentReceipt? = nil,
                identitySnapshotSHA256: String? = nil) {
        self.receiptIdentifier = receiptIdentifier
        self.manifestIdentifier = manifestIdentifier
        self.transactionIdentifier = transactionIdentifier
        self.verifiedArtifactSHA256 = Dictionary(uniqueKeysWithValues: verifiedArtifactSHA256.map { ($0.key, $0.value.lowercased()) })
        self.installedAt = installedAt
        self.isDeploymentVerified = isDeploymentVerified
        self.deploymentReceipt = deploymentReceipt
        self.identitySnapshotSHA256 = identitySnapshotSHA256?.lowercased()
    }
}

/// Canonical package entity. The identifier is InjectManager-owned and is not a Debian Package field.
public struct ManagedPackageRecord: Codable, Equatable, Sendable, Identifiable {
    public var id: String { managedPackageIdentifier }
    public let managedPackageIdentifier: String
    public let displayName: String
    public let version: String?
    public let architecture: String?
    public let description: String?
    public let author: String?
    public let maintainer: String?
    public let homepage: String?
    public let iconPath: String?
    public let originalFileName: String?
    public let originalInputSHA256: String?
    /// E1 batch lineage retained through E6, E8 and E9 read projections.
    public let sourceE1BatchIdentifier: String?
    public let sourceE1AnalysisDigest: String?
    public let inputFormat: ManagedPackageInputFormat
    public let manifestIdentifier: String
    public let receiptIdentifier: String
    public let pluginIdentifiers: [String]
    public let pluginIdentityDescriptors: [ManagedPluginIdentityDescriptor]
    public let state: ManagedPackageInventoryState
    public let installedAt: Date
    public let updatedAt: Date
    public init(managedPackageIdentifier: String, displayName: String, version: String? = nil,
                architecture: String? = nil, description: String? = nil, author: String? = nil,
                maintainer: String? = nil, homepage: String? = nil, iconPath: String? = nil,
                originalFileName: String? = nil, originalInputSHA256: String? = nil,
                sourceE1BatchIdentifier: String? = nil, sourceE1AnalysisDigest: String? = nil, inputFormat: ManagedPackageInputFormat, manifestIdentifier: String, receiptIdentifier: String,
                pluginIdentifiers: [String], pluginIdentityDescriptors: [ManagedPluginIdentityDescriptor] = [],
                state: ManagedPackageInventoryState = .installed,
                installedAt: Date = .now, updatedAt: Date = .now) {
        self.managedPackageIdentifier = managedPackageIdentifier
        self.displayName = displayName
        self.version = version
        self.architecture = architecture
        self.description = description
        self.author = author
        self.maintainer = maintainer
        self.homepage = homepage
        self.iconPath = iconPath
        self.originalFileName = originalFileName
        self.originalInputSHA256 = originalInputSHA256?.lowercased()
        self.sourceE1BatchIdentifier = sourceE1BatchIdentifier
        self.sourceE1AnalysisDigest = sourceE1AnalysisDigest?.lowercased()
        self.inputFormat = inputFormat
        self.manifestIdentifier = manifestIdentifier
        self.receiptIdentifier = receiptIdentifier
        self.pluginIdentifiers = Array(Set(pluginIdentifiers)).sorted()
        self.pluginIdentityDescriptors = pluginIdentityDescriptors.sorted { $0.pluginIdentifier < $1.pluginIdentifier }
        self.state = state
        self.installedAt = installedAt
        self.updatedAt = updatedAt
    }
    private enum CodingKeys: String, CodingKey {
        case managedPackageIdentifier, displayName, version, architecture, description, author, maintainer, homepage, iconPath
        case originalFileName, originalInputSHA256, sourceE1BatchIdentifier, sourceE1AnalysisDigest, inputFormat, manifestIdentifier, receiptIdentifier
        case pluginIdentifiers, pluginIdentityDescriptors, state, installedAt, updatedAt
    }
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        managedPackageIdentifier = try values.decode(String.self, forKey: .managedPackageIdentifier)
        displayName = try values.decode(String.self, forKey: .displayName)
        version = try values.decodeIfPresent(String.self, forKey: .version)
        architecture = try values.decodeIfPresent(String.self, forKey: .architecture)
        description = try values.decodeIfPresent(String.self, forKey: .description)
        author = try values.decodeIfPresent(String.self, forKey: .author)
        maintainer = try values.decodeIfPresent(String.self, forKey: .maintainer)
        homepage = try values.decodeIfPresent(String.self, forKey: .homepage)
        iconPath = try values.decodeIfPresent(String.self, forKey: .iconPath)
        originalFileName = try values.decodeIfPresent(String.self, forKey: .originalFileName)
        originalInputSHA256 = try values.decodeIfPresent(String.self, forKey: .originalInputSHA256)
        sourceE1BatchIdentifier = try values.decodeIfPresent(String.self, forKey: .sourceE1BatchIdentifier)
        sourceE1AnalysisDigest = try values.decodeIfPresent(String.self, forKey: .sourceE1AnalysisDigest)
        inputFormat = try values.decode(ManagedPackageInputFormat.self, forKey: .inputFormat)
        manifestIdentifier = try values.decode(String.self, forKey: .manifestIdentifier)
        receiptIdentifier = try values.decode(String.self, forKey: .receiptIdentifier)
        pluginIdentifiers = (try values.decodeIfPresent([String].self, forKey: .pluginIdentifiers) ?? []).sorted()
        pluginIdentityDescriptors = (try values.decodeIfPresent([ManagedPluginIdentityDescriptor].self, forKey: .pluginIdentityDescriptors) ?? []).sorted { $0.pluginIdentifier < $1.pluginIdentifier }
        state = try values.decodeIfPresent(ManagedPackageInventoryState.self, forKey: .state) ?? .installed
        installedAt = try values.decodeIfPresent(Date.self, forKey: .installedAt) ?? .distantPast
        updatedAt = try values.decodeIfPresent(Date.self, forKey: .updatedAt) ?? installedAt
    }
}

public enum ManagedPackageRegistrationError: Error, LocalizedError, Equatable {
    case manifestMismatch, unverifiedReceipt, artifactMismatch, invalidIdentity, missingPlugin(String)
    public var errorDescription: String? {
        switch self {
        case .manifestMismatch: return "Managed Package Manifest 与正式包记录不匹配。"
        case .unverifiedReceipt: return "缺少 E6 部署验证回执，不能登记为 Managed Package。"
        case .artifactMismatch: return "安装回执中的组件摘要与 Manifest 不一致。"
        case .invalidIdentity: return "Managed Package 身份或内容清单无效。"
        case .missingPlugin(let id): return "库存中不存在待归属的逻辑插件：\(id)"
        }
    }
}


public struct ManagedPackageReconciliationReport: Sendable, Equatable {
    public let checkedPackageCount: Int
    public let installedCount: Int
    public let modifiedCount: Int
    public let partiallyMissingCount: Int
    public let needsReconciliationCount: Int
    public let warnings: [String]
    public var isComplete: Bool { warnings.isEmpty && needsReconciliationCount == 0 }
}
