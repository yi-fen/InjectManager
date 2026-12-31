import Foundation

/// E2 performs bounded, non-mutating preflight and provenance validation only.
/// It deliberately has no converter registry, adapter selection or execution callback.
public struct E2ConversionArchitectureService: Sendable {
    public let evidenceLifetime: TimeInterval
    public init(evidenceLifetime: TimeInterval = 900) {
        self.evidenceLifetime = max(60, min(evidenceLifetime, 86_400))
    }

    public func assess(taskIdentifier: String, manifest: E1InputBatchManifest, analysis: E1PackageAnalysisResult,
                       source: DEBInspectionEvidence, environment: DeviceEnvironmentSnapshot,
                       binaryEvidence: E2BinaryEvidenceEnvelope? = nil,
                       packageEvidence: E2PackageEvidenceEnvelope? = nil,
                       now: Date = .now) -> E2ConversionAssessment {
        let installJobIdentifier = manifest.installJobIdentifier
        let inputManifestDigest = manifest.evidenceDigest ?? ""
        let sourceHash = source.provenance.sourceSHA256?.lowercased()
        let e1Digest = source.evidenceDigest?.lowercased() ?? ""
        let manifestDigest = inputManifestDigest.lowercased()
        let profile: E2ConversionBusinessProfile? = switch source.businessType {
        case .plugin: .plugin
        case .software: .software
        case .unknown, .mixed: nil
        }
        var reasons: [E2ConversionBlockReason] = []
        let environmentFingerprint = Self.environmentFingerprint(environment)
        let expires = now.addingTimeInterval(evidenceLifetime)
        let sourceHashForManifest = source.provenance.sourceSHA256?.lowercased()
        let sourceManifestEntry = manifest.files.first(where: {
            $0.kind == .deb && $0.sha256.lowercased() == (sourceHashForManifest ?? "") &&
            $0.byteCount == source.provenance.sourceByteCount
        })
        let analysisContainsSource = sourceManifestEntry.map { entry in
            analysis.inputs.contains(where: { $0.stagedRelativePath == entry.relativePath && $0.kind == .deb &&
                $0.debEvidence == source && $0.diagnostics == source.diagnostics })
        } ?? false

        guard manifest.schemaVersion == 3, manifest.hasValidEvidenceDigest(),
              analysis.installJobIdentifier == installJobIdentifier,
              analysis.batchIdentifier == manifest.batchIdentifier,
              analysis.inputManifestDigest == manifestDigest,
              analysisContainsSource else {
            reasons.append(.inputManifestBindingMissing)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .blocked, reasons, ["E1 Package Analysis 未能证明消费了当前 InstallJob 对应的 Schema-3 Manifest 和同一份 DEB Evidence。"], now, expires)
        }
        guard !installJobIdentifier.isEmpty else {
            reasons.append(.installJobBindingMissing)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .blocked, reasons, ["E2 必须绑定持久化 InstallJob。"], now, expires)
        }
        guard Self.isSHA256(manifestDigest) else {
            reasons.append(.inputManifestBindingMissing)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .blocked, reasons, ["缺少有效的 E1 Schema-3 Manifest Digest。"], now, expires)
        }
        guard source.integrity == .complete, source.hasControlArchive, source.hasPayloadArchive,
              source.evidenceDigest == source.calculatedEvidenceDigest,
              source.provenance.validator == "InjectManager.DEBIntegrityInspector",
              let sourceHash, Self.isSHA256(sourceHash), Self.isSHA256(e1Digest),
              source.provenance.sourceByteCount > 0,
              let sourcePath = source.provenance.sourceStandardizedPath, sourcePath.hasPrefix("/") else {
            reasons.append(source.integrity == .complete ? .invalidOrUnsealedInput : .incompletePackage)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .blocked, reasons, ["E2 只接受完整且已封存的 E1 DEB Evidence。"], now, expires)
        }
        guard let packageID = source.packageIdentifier, !packageID.isEmpty,
              let version = source.version, !version.isEmpty,
              let architecture = source.architecture, !architecture.isEmpty else {
            reasons.append(.sourceIdentityMissing)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .blocked, reasons, ["完整 DEB 缺少 Package/Version/Architecture 身份，不能形成 E2 预检结论。"], now, expires)
        }
        _ = packageID; _ = version; _ = architecture
        guard source.layout == .rootless else {
            reasons.append(.unsupportedDirection)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .blocked, reasons, ["当前仅评估 Rootless → RootHide 兼容性；不执行转换。"], now, expires)
        }
        guard environment.environment == .rootHide, !environment.hasConflict,
              environment.detectionConfidence != .low else {
            reasons.append(.environmentUnknownOrConflicting)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .blocked, reasons, ["目标环境必须由 E7 提供无冲突且至少 medium confidence 的 RootHide 画像。"], now, expires)
        }
        guard let profile else {
            reasons.append(.businessProfileUnknownOrMixed)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .blocked, reasons, ["Unknown/Mixed 包不得自动选择业务 Profile。"], now, expires)
        }
        guard let packageEvidence,
              packageEvidence.isBound(to: installJobIdentifier, manifest: manifestDigest, e1Digest: e1Digest, source: sourceHash) else {
            reasons.append(.evidenceDigestMismatch)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .analysisRequired, reasons, ["E2 包级审查证据缺失、过期或未绑定当前 InstallJob/E1 Manifest/E1 DEB Evidence。"], now, expires)
        }
        guard packageEvidence.assessedAt <= now, now.timeIntervalSince(packageEvidence.assessedAt) <= 86_400 else {
            reasons.append(.evidenceExpired)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .analysisRequired, reasons, ["E2 包级审查证据超过 24 小时有效窗口或时间戳异常。"], now, expires)
        }
        guard packageEvidence.isComplete, packageEvidence.payloadLayout != .unknown,
              packageEvidence.payloadLayout != .metadataOnly, packageEvidence.payloadLayout != .emptyOrUnrecognized else {
            reasons.append(.packageScriptsRequireReview)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .analysisRequired, reasons, ["Control、依赖、维护脚本、Payload 路径或文件系统元数据审查未闭合。"] + packageEvidence.unsupportedFindings,
                          now, expires)
        }
        guard let binaryEvidence else {
            reasons.append(.binaryEvidenceMissingOrStale)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .analysisRequired, reasons, ["缺少 Binary Intelligence Core 证据。"], now, expires)
        }
        guard binaryEvidence.generatedAt <= now, now.timeIntervalSince(binaryEvidence.generatedAt) <= 86_400 else {
            reasons.append(.evidenceExpired)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .analysisRequired, reasons, ["Binary Intelligence Core 证据超过 24 小时有效窗口或时间戳异常。"], now, expires)
        }
        guard binaryEvidence.isBound(to: installJobIdentifier, manifest: manifestDigest, e1Digest: e1Digest, source: sourceHash),
              binaryEvidence.analyzedComponentCount > 0, binaryEvidence.unresolvedComponentCount == 0,
              binaryEvidence.machOCoverage == .completeForDeclaredRequirements,
              binaryEvidence.objectiveCCoverage == .completeForDeclaredRequirements else {
            reasons.append(.binaryEvidenceMissingOrStale)
            return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                          .analysisRequired, reasons, ["Binary Intelligence Core 证据缺失、部分覆盖或与当前输入身份不一致。"], now, expires)
        }
        return result(taskIdentifier, installJobIdentifier, manifestDigest, e1Digest, source, profile, environmentFingerprint,
                      .preflightComplete, [], ["E2 非转换预检完成：只形成带时效的兼容性与证据结论；不调用转换器、不修改 DEB、不生成新包、不执行安装。"],
                      now, expires)
    }

    private func result(_ task: String, _ job: String, _ manifest: String, _ e1Digest: String,
                        _ source: DEBInspectionEvidence, _ profile: E2ConversionBusinessProfile?, _ environment: String,
                        _ status: E2ConversionAssessmentStatus, _ reasons: [E2ConversionBlockReason], _ diagnostics: [String],
                        _ now: Date, _ expires: Date) -> E2ConversionAssessment {
        .init(taskIdentifier: task, installJobIdentifier: job, inputManifestDigest: manifest,
              e1EvidenceDigest: e1Digest, sourceSHA256: source.provenance.sourceSHA256,
              sourcePackageIdentifier: source.packageIdentifier, sourceVersion: source.version,
              sourceLayout: source.layout, targetLayout: .rootHide, businessProfile: profile,
              status: status, blockReasons: reasons, diagnostics: diagnostics,
              assessedAt: now, expiresAt: expires, environmentFingerprint: environment)
    }

    public static func environmentFingerprint(_ value: DeviceEnvironmentSnapshot) -> String {
        let evidence = value.evidence.map { [$0.identifier, $0.observedValue, $0.source, $0.strength.rawValue].joined(separator: "|") }.sorted()
        let fields = ["E7-ENVIRONMENT-1", value.environment.rawValue, value.jailbreakRoot ?? "",
            value.rootSource, value.osVersion, value.architecture, value.hasConflict ? "1" : "0",
            value.detectionConfidence.rawValue, evidence.joined(separator: "\n")]
        return SHA256Digest.hex(Data(fields.joined(separator: "\u{1f}").utf8))
    }
    private static func isSHA256(_ value: String) -> Bool { value.count == 64 && value.allSatisfy { $0.isHexDigit } }
}
