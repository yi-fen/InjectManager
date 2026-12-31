import Foundation

public enum MachOFileKind: String, Codable, Sendable {
    case object = "MH_OBJECT"
    case execute = "MH_EXECUTE"
    case dylib = "MH_DYLIB"
    case bundle = "MH_BUNDLE"
    case dylinker = "MH_DYLINKER"
    case kextBundle = "MH_KEXT_BUNDLE"
    case fileset = "MH_FILESET"
    case unknown = "UNKNOWN"
}

public struct MachOImageInput: Codable, Equatable, Sendable, Identifiable {
    public var id: String { relativePath }
    public let relativePath: String
    public let data: Data
    public let expectedSHA256: String?
    public init(relativePath: String, data: Data, expectedSHA256: String? = nil) {
        self.relativePath = relativePath; self.data = data; self.expectedSHA256 = expectedSHA256?.lowercased()
    }
}

public struct MachOImageEvidence: Codable, Equatable, Sendable, Identifiable {
    public var id: String { relativePath }
    public let relativePath: String
    public let sha256: String
    public let byteCount: UInt64
    public let fileKinds: [MachOFileKind]
    public let architectures: [String]
    public let installNames: [String]
    public let dependencies: [String]
    public let runpaths: [String]
    public let minimumOSValues: [UInt32]
    public let hasObjectiveCMetadataMarkers: Bool
    public let hasExportsTrie: Bool
    public let hasChainedFixups: Bool
    public let isPluginBinaryCandidate: Bool
    public let diagnostics: [String]

    public init(relativePath: String, sha256: String, byteCount: UInt64, fileKinds: [MachOFileKind],
                architectures: [String], installNames: [String], dependencies: [String], runpaths: [String],
                minimumOSValues: [UInt32], hasObjectiveCMetadataMarkers: Bool, hasExportsTrie: Bool,
                hasChainedFixups: Bool, isPluginBinaryCandidate: Bool, diagnostics: [String]) {
        self.relativePath = relativePath; self.sha256 = sha256; self.byteCount = byteCount
        self.fileKinds = fileKinds; self.architectures = architectures; self.installNames = installNames
        self.dependencies = dependencies; self.runpaths = runpaths; self.minimumOSValues = minimumOSValues
        self.hasObjectiveCMetadataMarkers = hasObjectiveCMetadataMarkers; self.hasExportsTrie = hasExportsTrie
        self.hasChainedFixups = hasChainedFixups; self.isPluginBinaryCandidate = isPluginBinaryCandidate
        self.diagnostics = diagnostics
    }
}

public struct PluginMachOAnalysisReport: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let analyzedImageCount: Int
    public let pluginBinaryCandidateCount: Int
    public let images: [MachOImageEvidence]
    public let diagnostics: [String]
    public let isComplete: Bool
    public init(schemaVersion: Int, analyzedImageCount: Int, pluginBinaryCandidateCount: Int,
                images: [MachOImageEvidence], diagnostics: [String], isComplete: Bool) {
        self.schemaVersion = schemaVersion; self.analyzedImageCount = analyzedImageCount
        self.pluginBinaryCandidateCount = pluginBinaryCandidateCount; self.images = images
        self.diagnostics = diagnostics; self.isComplete = isComplete
    }
}
