import Foundation

public enum E1AnalysisDepth: String, Codable, Sendable { case installationPreflight, full }

public enum E1BatchCompositionKind: String, Codable, Sendable {
    case singleDEB, singleZIP, standaloneComponents, multipleDEBs, bundleOrDirectory, multipleArchives, mixedInputs, unknown
}

public enum E1PluginPairingStatus: String, Codable, Sendable {
    case paired, missingPlist, missingDylib, ambiguous, invalidPlist
}

/// E1's structural grouping only. It does not claim E3 plugin identity/deep analysis.
public struct E1PluginComponentGroup: Codable, Equatable, Sendable {
    public let groupIdentifier: String
    public let dylibPaths: [String]
    public let plistPaths: [String]
    public let pairingStatus: E1PluginPairingStatus
    public let filterTargetIdentifiers: [String]
    public let diagnostics: [String]
    public init(groupIdentifier: String, dylibPaths: [String], plistPaths: [String],
                pairingStatus: E1PluginPairingStatus, filterTargetIdentifiers: [String] = [], diagnostics: [String] = []) {
        self.groupIdentifier = groupIdentifier; self.dylibPaths = dylibPaths; self.plistPaths = plistPaths
        self.pairingStatus = pairingStatus; self.filterTargetIdentifiers = filterTargetIdentifiers
        self.diagnostics = diagnostics
    }
}

public enum E1ClassificationConfidence: String, Codable, Sendable { case decisive, corroborating, insufficient, conflicting }

/// Shared parser used by intake, ZIP, directory and DEB component discovery.
public enum E1FilterPlistInspector {
    public static func inspect(_ data: Data) -> (isValidFilter: Bool, targetIdentifiers: [String], diagnostics: [String]) {
        guard data.count <= 4 * 1024 * 1024,
              let root = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
              let filter = root["Filter"] as? [String: Any] else {
            return (false, [], ["不是可识别的 Filter Plist：缺少合法顶层 Filter 字典或 Plist 无法解析。"])
        }
        let supportedKeys: Set<String> = ["Bundles", "Executables", "Classes", "Methods", "Selectors", "ImageNames"]
        let recognized = filter.keys.filter { supportedKeys.contains($0) }
        guard !recognized.isEmpty else {
            return (false, [], ["Filter 字典没有可识别的目标匹配字段。"])
        }
        var targets: [String] = []
        for key in ["Bundles", "Executables"] {
            if let values = filter[key] as? [String] {
                targets.append(contentsOf: values.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
            } else if filter[key] != nil {
                return (false, [], ["Filter.\(key) 类型无效；必须为字符串数组。"])
            }
        }
        for key in ["Classes", "Methods", "Selectors", "ImageNames"] where filter[key] != nil {
            guard filter[key] is [String] else { return (false, [], ["Filter.\(key) 类型无效；必须为字符串数组。"] ) }
        }
        return (true, Array(Set(targets)).sorted(), [])
    }
}

public struct E1AnalyzedInput: Codable, Equatable, Sendable {
    public let stagedRelativePath: String
    /// Relative directory under the immutable E1 staging root containing this input's component files. Empty means the staging root itself.
    public let componentRootRelativePath: String?
    public let kind: E1InputKind
    public let debEvidence: DEBInspectionEvidence?
    public let standaloneBinaryEvidence: BinaryEvidenceReport?
    public let sharedCacheEvidence: DyldSharedCacheEvidenceReport?
    public let businessType: E1PackageBusinessType
    public let components: [E1PayloadComponentEvidence]
    public let diagnostics: [String]
    public init(stagedRelativePath: String, kind: E1InputKind, componentRootRelativePath: String? = nil, debEvidence: DEBInspectionEvidence? = nil,
                standaloneBinaryEvidence: BinaryEvidenceReport? = nil, sharedCacheEvidence: DyldSharedCacheEvidenceReport? = nil, businessType: E1PackageBusinessType = .unknown,
                components: [E1PayloadComponentEvidence] = [], diagnostics: [String] = []) {
        self.stagedRelativePath = stagedRelativePath; self.componentRootRelativePath = componentRootRelativePath; self.kind = kind; self.debEvidence = debEvidence
        self.standaloneBinaryEvidence = standaloneBinaryEvidence; self.sharedCacheEvidence = sharedCacheEvidence; self.businessType = businessType
        self.components = components; self.diagnostics = diagnostics
    }
}

public struct E1PackageAnalysisResult: Codable, Equatable, Sendable {
    public let batchIdentifier: String
    public let installJobIdentifier: String
    /// Binds analysis output to the exact Schema-3 E1 input manifest consumed by the analyzer.
    public let inputManifestDigest: String?
    public let inputs: [E1AnalyzedInput]
    public let businessType: E1PackageBusinessType
    public let components: [E1PayloadComponentEvidence]
    public let diagnostics: [String]
    public let batchComposition: E1BatchCompositionKind
    public let pluginGroups: [E1PluginComponentGroup]
    public let classificationConfidence: E1ClassificationConfidence
    public init(batchIdentifier: String, installJobIdentifier: String, inputManifestDigest: String? = nil,
                inputs: [E1AnalyzedInput], businessType: E1PackageBusinessType,
                components: [E1PayloadComponentEvidence], diagnostics: [String],
                batchComposition: E1BatchCompositionKind = .unknown,
                pluginGroups: [E1PluginComponentGroup] = [],
                classificationConfidence: E1ClassificationConfidence = .insufficient) {
        self.batchIdentifier = batchIdentifier; self.installJobIdentifier = installJobIdentifier
        self.inputManifestDigest = inputManifestDigest; self.inputs = inputs
        self.businessType = businessType; self.components = components; self.diagnostics = diagnostics
        self.batchComposition = batchComposition; self.pluginGroups = pluginGroups
        self.classificationConfidence = classificationConfidence
    }
    private enum CodingKeys: String, CodingKey {
        case batchIdentifier, installJobIdentifier, inputManifestDigest, inputs, businessType, components, diagnostics
        case batchComposition, pluginGroups, classificationConfidence
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        batchIdentifier = try c.decode(String.self, forKey: .batchIdentifier)
        installJobIdentifier = try c.decode(String.self, forKey: .installJobIdentifier)
        inputManifestDigest = try c.decodeIfPresent(String.self, forKey: .inputManifestDigest)
        inputs = try c.decode([E1AnalyzedInput].self, forKey: .inputs)
        businessType = try c.decode(E1PackageBusinessType.self, forKey: .businessType)
        components = try c.decode([E1PayloadComponentEvidence].self, forKey: .components)
        diagnostics = try c.decode([String].self, forKey: .diagnostics)
        batchComposition = try c.decodeIfPresent(E1BatchCompositionKind.self, forKey: .batchComposition) ?? .unknown
        pluginGroups = try c.decodeIfPresent([E1PluginComponentGroup].self, forKey: .pluginGroups) ?? []
        classificationConfidence = try c.decodeIfPresent(E1ClassificationConfidence.self, forKey: .classificationConfidence) ?? .insufficient
    }
    public var hasClassificationBlockers: Bool {
        classificationConfidence == .insufficient || classificationConfidence == .conflicting ||
        pluginGroups.contains { $0.pairingStatus != .paired }
    }
    public var hasUnresolvedInputs: Bool { inputs.contains { !$0.diagnostics.isEmpty || $0.debEvidence?.integrity == .requiresDeepValidation || $0.debEvidence?.integrity == .invalid } }
}
