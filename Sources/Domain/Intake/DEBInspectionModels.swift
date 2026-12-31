import Foundation

public enum DEBIntegrityState: String, Codable, Sendable { case complete, incompleteUsable, invalid, requiresDeepValidation }
public enum DEBPackageLayout: String, Codable, Sendable { case rootless, rootHide, rootful, mixed, unknown }
public enum DEBEvidenceStrength: String, Codable, Sendable { case decisive, corroborating, conflicting, insufficient }
public enum E1PackageBusinessType: String, Codable, Sendable { case plugin, software, unknown, mixed }
public enum E1PayloadComponentKind: String, Codable, Sendable { case machO, dynamicLibrary, frameworkBinary, applicationBundle, filterPlist, informationPlist, resource, executable, directory, symlink }

public struct E1PayloadComponentEvidence: Codable, Equatable, Sendable {
    public let relativePath: String
    public let kind: E1PayloadComponentKind
    public let byteCount: UInt64
    public let sha256: String?
    public let binaryEvidence: BinaryEvidenceReport?
    public let diagnostics: [String]
    public init(relativePath: String, kind: E1PayloadComponentKind, byteCount: UInt64 = 0, sha256: String? = nil,
                binaryEvidence: BinaryEvidenceReport? = nil, diagnostics: [String] = []) {
        self.relativePath = relativePath; self.kind = kind; self.byteCount = byteCount; self.sha256 = sha256
        self.binaryEvidence = binaryEvidence; self.diagnostics = diagnostics
    }
}
public struct DEBLayoutEvidence: Codable, Equatable, Sendable {
    public let identifier: String; public let observedValue: String; public let source: String; public let strength: DEBEvidenceStrength
    public init(identifier: String, observedValue: String, source: String, strength: DEBEvidenceStrength) {
        self.identifier = identifier; self.observedValue = observedValue; self.source = source; self.strength = strength
    }
}
public struct DEBInspectionProvenance: Codable, Equatable, Sendable {
    public let sourceSHA256: String?; public let sourceByteCount: UInt64; public let sourceStandardizedPath: String?
    public let sourceModificationNanoseconds: Int64?; public let controlSHA256: String?; public let payloadArchiveSHA256: String?
    public let controlMemberName: String?; public let payloadMemberName: String?; public let validator: String; public let validatorVersion: String
    public init(sourceSHA256: String? = nil, sourceByteCount: UInt64 = 0, sourceStandardizedPath: String? = nil,
                sourceModificationNanoseconds: Int64? = nil, controlSHA256: String? = nil, payloadArchiveSHA256: String? = nil,
                controlMemberName: String? = nil, payloadMemberName: String? = nil, validator: String = "InjectManager.DEBIntegrityInspector", validatorVersion: String = "0.0.16") {
        self.sourceSHA256 = sourceSHA256; self.sourceByteCount = sourceByteCount; self.sourceStandardizedPath = sourceStandardizedPath
        self.sourceModificationNanoseconds = sourceModificationNanoseconds; self.controlSHA256 = controlSHA256
        self.payloadArchiveSHA256 = payloadArchiveSHA256; self.controlMemberName = controlMemberName; self.payloadMemberName = payloadMemberName
        self.validator = validator; self.validatorVersion = validatorVersion
    }
}
public struct DEBInspectionEvidence: Codable, Equatable, Sendable {
    public let integrity: DEBIntegrityState; public let layout: DEBPackageLayout; public let packageIdentifier: String?
    public let version: String?; public let architecture: String?; public let hasControlArchive: Bool; public let hasPayloadArchive: Bool
    public let payloadPaths: [String]; public let diagnostics: [String]; public let provenance: DEBInspectionProvenance
    public let layoutEvidence: [DEBLayoutEvidence]; public let semanticFindings: [String]; public let evidenceDigest: String?
    public let businessType: E1PackageBusinessType
    public let components: [E1PayloadComponentEvidence]
    public init(integrity: DEBIntegrityState, layout: DEBPackageLayout = .unknown, packageIdentifier: String? = nil,
                version: String? = nil, architecture: String? = nil, hasControlArchive: Bool = false, hasPayloadArchive: Bool = false,
                payloadPaths: [String] = [], diagnostics: [String] = [], provenance: DEBInspectionProvenance = .init(),
                layoutEvidence: [DEBLayoutEvidence] = [], semanticFindings: [String] = [], evidenceDigest: String? = nil,
                businessType: E1PackageBusinessType = .unknown, components: [E1PayloadComponentEvidence] = []) {
        self.integrity = integrity; self.layout = layout; self.packageIdentifier = packageIdentifier; self.version = version
        self.architecture = architecture; self.hasControlArchive = hasControlArchive; self.hasPayloadArchive = hasPayloadArchive
        self.payloadPaths = payloadPaths; self.diagnostics = diagnostics; self.provenance = provenance
        self.layoutEvidence = layoutEvidence; self.semanticFindings = semanticFindings; self.evidenceDigest = evidenceDigest
        self.businessType = businessType; self.components = components
    }
    public var calculatedEvidenceDigest: String {
        var fields: [String] = []
        fields.append(integrity.rawValue)
        fields.append(layout.rawValue)
        fields.append(packageIdentifier ?? "")
        fields.append(version ?? "")
        fields.append(architecture ?? "")
        fields.append(hasControlArchive ? "1" : "0")
        fields.append(hasPayloadArchive ? "1" : "0")
        fields.append(provenance.sourceSHA256 ?? "")
        fields.append(String(provenance.sourceByteCount))
        fields.append(provenance.controlSHA256 ?? "")
        fields.append(provenance.payloadArchiveSHA256 ?? "")
        fields.append(businessType.rawValue)
        fields.append(payloadPaths.sorted().joined(separator: "\n"))
        var componentFacts: [String] = []
        for item in components {
            let analyzer = item.binaryEvidence?.analyzerVersion ?? ""
            let architectures = item.binaryEvidence?.architectures.joined(separator: ",") ?? ""
            componentFacts.append([item.relativePath, item.kind.rawValue, item.sha256 ?? "", analyzer, architectures].joined(separator: "|"))
        }
        fields.append(componentFacts.sorted().joined(separator: "\n"))
        let layoutFacts = layoutEvidence.map { item in item.identifier + "=" + item.observedValue + "|" + item.source + "|" + item.strength.rawValue }
        fields.append(layoutFacts.sorted().joined(separator: "\n"))
        fields.append(semanticFindings.sorted().joined(separator: "\n"))
        fields.append(diagnostics.sorted().joined(separator: "\n"))
        return SHA256Digest.hex(Data(fields.joined(separator: "\u{1f}").utf8))
    }
}
