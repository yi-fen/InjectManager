import Foundation


/// DEB 完整性验证 production boundary: ar preflight + deep compression/tar/control/payload validation.
/// Source identity is checked before/after inspection; a changed file invalidates the evidence.
public struct DEBIntegrityInspectionService: Sendable {
    private let containerInspector: DEBContainerParser
    private let deepInspector: DEBArchiveValidator
    public init(containerInspector: DEBContainerParser = .init(), deepInspector: DEBArchiveValidator = .init()) {
        self.containerInspector = containerInspector; self.deepInspector = deepInspector
    }
    public init(binaryCore: any BinaryIntelligencePort) {
        self.init(binaryEvidenceProvider: binaryCore)
    }
    public init(binaryEvidenceProvider: any BinaryEvidenceProviding) {
        self.containerInspector = .init(); self.deepInspector = .init(binaryEvidenceProvider: binaryEvidenceProvider)
    }
    public func inspect(_ url: URL) async -> DEBInspectionEvidence {
        do {
            let before = try SHA256Digest.fileHex(at: url)
            let attrsBefore = try FileManager.default.attributesOfItem(atPath: url.path)
            let preflight = try containerInspector.preflight(url)
            let deep: DEBInspectionEvidence
            if preflight.integrity == .invalid { deep = preflight }
            else { deep = try await deepInspector.deeplyInspect(url) }
            let after = try SHA256Digest.fileHex(at: url)
            let attrsAfter = try FileManager.default.attributesOfItem(atPath: url.path)
            let dateBefore = attrsBefore[.modificationDate] as? Date
            let dateAfter = attrsAfter[.modificationDate] as? Date
            guard before.digest == after.digest, before.byteCount == after.byteCount, dateBefore == dateAfter else {
                return .init(integrity: .invalid, diagnostics: ["DEB 完整性验证期间源文件发生变化，证据作废。"])
            }
            if preflight.integrity == .invalid && deep.integrity != .invalid {
                return .init(integrity: .invalid, diagnostics: ["DEB 外层预检与深度验证分类冲突，拒绝升级。"])
            }
            if preflight.integrity != .invalid && deep.integrity != .requiresDeepValidation &&
                (preflight.hasControlArchive != deep.hasControlArchive || preflight.hasPayloadArchive != deep.hasPayloadArchive) {
                return .init(integrity: .invalid, diagnostics: deep.diagnostics + ["DEB 外层预检与深度验证核心成员证据不一致。"])
            }
            let old = deep.provenance
            let provenance = DEBInspectionProvenance(sourceSHA256: before.digest, sourceByteCount: before.byteCount,
                sourceStandardizedPath: url.standardizedFileURL.path,
                sourceModificationNanoseconds: dateAfter.map { Int64($0.timeIntervalSince1970 * 1_000_000_000) },
                controlSHA256: old.controlSHA256, payloadArchiveSHA256: old.payloadArchiveSHA256,
                controlMemberName: old.controlMemberName, payloadMemberName: old.payloadMemberName,
                validator: "InjectManager.DEBIntegrityInspector", validatorVersion: "0.0.48-build57")
            let sealed = DEBInspectionEvidence(integrity: deep.integrity, layout: deep.layout,
                packageIdentifier: deep.packageIdentifier, version: deep.version, architecture: deep.architecture,
                hasControlArchive: deep.hasControlArchive || (deep.integrity == .requiresDeepValidation && preflight.hasControlArchive),
                hasPayloadArchive: deep.hasPayloadArchive || (deep.integrity == .requiresDeepValidation && preflight.hasPayloadArchive),
                payloadPaths: deep.payloadPaths, diagnostics: deep.diagnostics, provenance: provenance,
                layoutEvidence: deep.layoutEvidence, semanticFindings: deep.semanticFindings, businessType: deep.businessType, components: deep.components)
            return .init(integrity: sealed.integrity, layout: sealed.layout, packageIdentifier: sealed.packageIdentifier,
                version: sealed.version, architecture: sealed.architecture, hasControlArchive: sealed.hasControlArchive,
                hasPayloadArchive: sealed.hasPayloadArchive, payloadPaths: sealed.payloadPaths, diagnostics: sealed.diagnostics,
                provenance: sealed.provenance, layoutEvidence: sealed.layoutEvidence, semanticFindings: sealed.semanticFindings,
                evidenceDigest: sealed.calculatedEvidenceDigest, businessType: sealed.businessType, components: sealed.components)
        } catch {
            return .init(integrity: .requiresDeepValidation, diagnostics: ["DEB 验证无法确认 DEB 完整性：\(error.localizedDescription)"])
        }
    }
}
