import Foundation

/// Original acquisition route. A later remote match is an association, never a rewrite of this fact.
public enum ManagedPluginSourceKind: String, Codable, Sendable { case localImport, repositoryDownload }
public enum ManagedPluginRepositoryTrust: String, Codable, Sendable { case authenticated, unauthenticated, unknown }
public enum ManagedPluginVersionKind: String, Codable, Sendable {
    case debianPackageVersion, bundleShortVersion, bundleBuildVersion
    case machOCurrentVersion, machOSourceVersion, extractedString, userSupplied, unknown
}
public enum ManagedPluginVersionOrigin: String, Codable, Sendable {
    case debianControl, repositoryPackagesIndex, bundleInfoPlist, machOLoadCommand, binaryString, userInput
}
public enum ManagedPluginPlistProvenance: String, Codable, Sendable { case native, injectManagerGenerated }

public struct ManagedPluginVersionEvidence: Codable, Equatable, Sendable {
    public let value: String
    public let kind: ManagedPluginVersionKind
    public let origin: ManagedPluginVersionOrigin
    public let confidence: EvidenceConfidence
    public let componentRelativePath: String?
    public init(value: String, kind: ManagedPluginVersionKind, origin: ManagedPluginVersionOrigin,
                confidence: EvidenceConfidence = .observed, componentRelativePath: String? = nil) {
        self.value = value; self.kind = kind; self.origin = origin
        self.confidence = confidence; self.componentRelativePath = componentRelativePath
    }
}

public struct ManagedPluginDylibIdentity: Codable, Equatable, Sendable {
    public let componentRelativePath: String
    public let sha256: String
    public let architecture: String
    public let machOUUID: String?
    public let installName: String?
    /// Mach-O's encoded LC_ID_DYLIB current_version; not a product release version.
    public let currentVersionRaw: UInt32?
    public let compatibilityVersionRaw: UInt32?
    /// LC_SOURCE_VERSION is retained as raw hexadecimal evidence, not interpreted as product version.
    public let sourceVersionRaw: String?
    public let platform: UInt32?
    public let minimumOS: UInt32?
    public let analyzerVersion: String?
    public init(componentRelativePath: String, sha256: String, architecture: String, machOUUID: String? = nil,
                installName: String? = nil, currentVersionRaw: UInt32? = nil, compatibilityVersionRaw: UInt32? = nil,
                sourceVersionRaw: String? = nil, platform: UInt32? = nil, minimumOS: UInt32? = nil,
                analyzerVersion: String? = nil) {
        self.componentRelativePath = componentRelativePath; self.sha256 = sha256.lowercased()
        self.architecture = architecture; self.machOUUID = machOUUID; self.installName = installName
        self.currentVersionRaw = currentVersionRaw; self.compatibilityVersionRaw = compatibilityVersionRaw
        self.sourceVersionRaw = sourceVersionRaw; self.platform = platform; self.minimumOS = minimumOS
        self.analyzerVersion = analyzerVersion
    }
}

public struct ManagedPluginPlistIdentity: Codable, Equatable, Sendable {
    public let componentRelativePath: String
    public let sha256: String
    public let provenance: ManagedPluginPlistProvenance
    public let generatorVersion: String?
    public let analysisEvidenceIdentifier: String?
    public let targetBundleIdentifiers: [String]
    public init(componentRelativePath: String, sha256: String, provenance: ManagedPluginPlistProvenance,
                generatorVersion: String? = nil, analysisEvidenceIdentifier: String? = nil,
                targetBundleIdentifiers: [String] = []) {
        self.componentRelativePath = componentRelativePath; self.sha256 = sha256.lowercased()
        self.provenance = provenance; self.generatorVersion = generatorVersion
        self.analysisEvidenceIdentifier = analysisEvidenceIdentifier
        self.targetBundleIdentifiers = Array(Set(targetBundleIdentifiers.map { $0.lowercased() })).sorted()
    }
}

public struct ManagedPluginSourceProvenance: Codable, Equatable, Sendable {
    public let kind: ManagedPluginSourceKind
    public let originalFileName: String?
    public let originalInputSHA256: String?
    public let debianPackageIdentifier: String?
    public let debianVersion: String?
    public let debianArchitecture: String?
    public let repositoryIdentifier: String?
    public let repositoryName: String?
    public let repositoryComponent: String?
    public let packageFilename: String?
    public let downloadURL: String?
    public let repositoryTrust: ManagedPluginRepositoryTrust
    public init(kind: ManagedPluginSourceKind, originalFileName: String? = nil, originalInputSHA256: String? = nil,
                debianPackageIdentifier: String? = nil, debianVersion: String? = nil, debianArchitecture: String? = nil,
                repositoryIdentifier: String? = nil, repositoryName: String? = nil, repositoryComponent: String? = nil,
                packageFilename: String? = nil, downloadURL: String? = nil,
                repositoryTrust: ManagedPluginRepositoryTrust = .unknown) {
        self.kind = kind; self.originalFileName = originalFileName
        self.originalInputSHA256 = originalInputSHA256?.lowercased()
        self.debianPackageIdentifier = debianPackageIdentifier; self.debianVersion = debianVersion
        self.debianArchitecture = debianArchitecture; self.repositoryIdentifier = repositoryIdentifier
        self.repositoryName = repositoryName; self.repositoryComponent = repositoryComponent
        self.packageFilename = packageFilename; self.downloadURL = downloadURL; self.repositoryTrust = repositoryTrust
    }
}

/// Immutable per-plugin identity snapshot carried from preparation through E6 and persisted by E8.
/// Empty Debian identity is valid for a local Dylib import; it must never be guessed from a filename.
public struct ManagedPluginIdentityDescriptor: Codable, Equatable, Sendable, Identifiable {
    public var id: String { pluginIdentifier }
    public let pluginIdentifier: String
    public let displayName: String
    public let productIdentifier: String?
    public let debianPackageIdentifier: String?
    public let productVersion: String?
    public let architecture: String?
    public let source: ManagedPluginSourceProvenance
    public let versionEvidence: [ManagedPluginVersionEvidence]
    public let dylibs: [ManagedPluginDylibIdentity]
    public let plists: [ManagedPluginPlistIdentity]
    public init(pluginIdentifier: String, displayName: String, productIdentifier: String? = nil,
                debianPackageIdentifier: String? = nil, productVersion: String? = nil, architecture: String? = nil,
                source: ManagedPluginSourceProvenance, versionEvidence: [ManagedPluginVersionEvidence] = [],
                dylibs: [ManagedPluginDylibIdentity] = [], plists: [ManagedPluginPlistIdentity] = []) {
        self.pluginIdentifier = pluginIdentifier; self.displayName = displayName
        self.productIdentifier = productIdentifier; self.debianPackageIdentifier = debianPackageIdentifier
        self.productVersion = productVersion; self.architecture = architecture; self.source = source
        self.versionEvidence = versionEvidence.sorted { ($0.componentRelativePath ?? "", $0.kind.rawValue, $0.value) < ($1.componentRelativePath ?? "", $1.kind.rawValue, $1.value) }
        self.dylibs = dylibs.sorted { $0.componentRelativePath < $1.componentRelativePath }
        self.plists = plists.sorted { $0.componentRelativePath < $1.componentRelativePath }
    }
}

public enum ManagedPluginIdentityDigest {
    public static func sha256(_ descriptors: [ManagedPluginIdentityDescriptor]) -> String? {
        guard !descriptors.isEmpty else { return nil }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(descriptors.sorted { $0.pluginIdentifier < $1.pluginIdentifier }) else { return nil }
        return SHA256Digest.hex(data)
    }
}
