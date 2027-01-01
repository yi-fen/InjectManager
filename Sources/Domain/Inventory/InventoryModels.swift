import Foundation

public enum InventoryOwnership: String, Codable, Sendable { case packageManager, injectManager, unknown }
public enum InventoryPackageKind: String, Codable, Sendable { case dpkgPackage, managedPackage, looseComponent, unknown }
public struct InventoryComponent: Identifiable, Codable, Hashable, Sendable {
    public var id: String { path }
    public let name: String
    public let kind: String
    public let path: String
    public init(name: String, kind: String, path: String) { self.name = name; self.kind = kind; self.path = path }
}
public struct InventoryBinaryEvidencePresentation: Sendable {
    public let relativePath: String
    public let sha256: String
    public let byteCount: UInt64
    public let sliceCount: Int
    public let architectures: [String]
    public let isUniversal: Bool
    public let fileTypes: [UInt32]
    public let uuids: [String]
    public let installNames: [String]
    public let platformValues: [UInt32]
    public let minimumOSValues: [UInt32]
    public let dependencies: [String]
    public let objectiveCSections: [String]
    public let hasObjectiveCSectionEvidence: Bool
    public let hasExportsTrie: Bool
    public let hasChainedFixups: Bool
    public let analyzerVersion: String
    public let availableCapabilities: [String]
    public let unavailableCapabilities: [String]
    public let diagnostics: [String]
    public init(relativePath: String, report: BinaryEvidenceReport) {
        self.relativePath = relativePath; self.sha256 = report.contentSHA256 ?? ""
        self.byteCount = report.byteCount; self.sliceCount = report.sliceCount
        self.architectures = report.architectures; self.isUniversal = report.isUniversal
        self.fileTypes = Array(Set(report.slices.map(\.fileType))).sorted()
        self.uuids = Array(Set(report.slices.compactMap(\.uuid))).sorted()
        self.installNames = Array(Set(report.slices.compactMap(\.installName))).sorted()
        self.platformValues = Array(Set(report.slices.compactMap(\.platform))).sorted()
        self.minimumOSValues = Array(Set(report.slices.compactMap(\.minimumOS))).sorted()
        self.dependencies = Array(Set(report.slices.flatMap(\.dependencies))).sorted()
        self.objectiveCSections = Array(Set(report.slices.flatMap { $0.objectiveC.recognizedObjectiveCSections })).sorted()
        self.hasObjectiveCSectionEvidence = report.slices.contains { $0.objectiveC.hasObjectiveCSectionEvidence }
        self.hasExportsTrie = report.slices.contains(where: \.hasExportsTrie)
        self.hasChainedFixups = report.slices.contains(where: \.hasChainedFixups)
        self.analyzerVersion = report.analyzerVersion
        self.availableCapabilities = report.availableCapabilities.map(\.rawValue).sorted()
        self.unavailableCapabilities = report.unavailableCapabilities.map(\.rawValue).sorted()
        self.diagnostics = report.diagnostics
    }
}

public struct InventoryApplication: Identifiable, Codable, Hashable, Sendable {
    public var id: String { bundleIdentifier.lowercased() }
    public let bundleIdentifier: String
    public let displayName: String
    public let version: String?
    public let buildVersion: String?
    public let bundlePath: String
    public let isSystemApplication: Bool
    public let isVerified: Bool
    public let executableName: String?
    public let executablePath: String?
    /// A resolved loose icon file inside the bundle. Asset-catalog icons use `iconAssetName`.
    public let iconPath: String?
    /// The CFBundleIconName / asset-catalog name used with `Bundle.image(forResource:)`-style lookup.
    public let iconAssetName: String?
    public init(bundleIdentifier: String, displayName: String, version: String? = nil, buildVersion: String? = nil, bundlePath: String, isSystemApplication: Bool, isVerified: Bool, executableName: String? = nil, executablePath: String? = nil, iconPath: String? = nil, iconAssetName: String? = nil) {
        self.bundleIdentifier = bundleIdentifier; self.displayName = displayName; self.version = version; self.buildVersion = buildVersion
        self.bundlePath = bundlePath; self.isSystemApplication = isSystemApplication; self.isVerified = isVerified
        self.executableName = executableName; self.executablePath = executablePath
        self.iconPath = iconPath; self.iconAssetName = iconAssetName
    }
}
public struct InventoryPlugin: Identifiable, Codable, Hashable, Sendable {
    public var id: String { identifier }
    /// Stable ownership-qualified identity used by Package grouping and Package-wide policy.
    public var packageGroupIdentifier: String {
        if let managedPackageIdentifier, !managedPackageIdentifier.isEmpty { return "managed:\(managedPackageIdentifier.lowercased())" }
        if ownership == .packageManager, let packageIdentifier, !packageIdentifier.isEmpty {
            return "dpkg:\((packageDatabaseRoot ?? "").lowercased()):\(packageIdentifier.lowercased()):\((architecture ?? "all").lowercased())"
        }
        return "loose:\(identifier.lowercased())"
    }
    public let identifier: String
    public let displayName: String
    /// Debian Package field only; never reused for the InjectManager Managed Package ID.
    public let packageIdentifier: String?
    public let managedPackageIdentifier: String?
    public let version: String?
    public let architecture: String?
    public let packageStatus: String?
    public let ownership: InventoryOwnership
    public let packageKind: InventoryPackageKind
    public let components: [InventoryComponent]
    public let associatedBundleIdentifiers: [String]
    public let isVerified: Bool
    public let author: String?
    public let maintainer: String?
    public let sourceName: String?
    public let packageDatabaseRoot: String?
    /// User-managed extension relations are kept separate from native Filter.Bundles evidence.
    public let extendedAssociatedBundleIdentifiers: [String]
    public init(identifier: String, displayName: String, packageIdentifier: String? = nil, managedPackageIdentifier: String? = nil, version: String? = nil, architecture: String? = nil, packageStatus: String? = nil, ownership: InventoryOwnership, packageKind: InventoryPackageKind, components: [InventoryComponent], associatedBundleIdentifiers: [String] = [], isVerified: Bool, author: String? = nil, maintainer: String? = nil, sourceName: String? = nil, packageDatabaseRoot: String? = nil, extendedAssociatedBundleIdentifiers: [String] = []) {
        self.identifier = identifier; self.displayName = displayName; self.packageIdentifier = packageIdentifier; self.managedPackageIdentifier = managedPackageIdentifier; self.version = version
        self.architecture = architecture; self.packageStatus = packageStatus; self.ownership = ownership; self.packageKind = packageKind
        self.components = components; self.associatedBundleIdentifiers = associatedBundleIdentifiers; self.isVerified = isVerified
        self.author = author; self.maintainer = maintainer; self.sourceName = sourceName; self.packageDatabaseRoot = packageDatabaseRoot
        self.extendedAssociatedBundleIdentifiers = extendedAssociatedBundleIdentifiers
    }
}
public struct InventoryScanMetadata: Codable, Equatable, Sendable {
    public let scanID: String
    public let scannedAt: Date
    public let source: String
    public let warnings: [String]
    public let isAuthoritative: Bool
    public let isComplete: Bool
    public init(scanID: String = UUID().uuidString, scannedAt: Date = .now, source: String, warnings: [String] = [], isAuthoritative: Bool, isComplete: Bool) {
        self.scanID = scanID; self.scannedAt = scannedAt; self.source = source; self.warnings = warnings
        self.isAuthoritative = isAuthoritative; self.isComplete = isComplete
    }
}
