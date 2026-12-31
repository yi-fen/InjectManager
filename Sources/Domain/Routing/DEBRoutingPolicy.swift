import Foundation

/// Pure policy. It consumes E1 facts, E7 environment facts and persisted user settings;
/// it does not invoke E2, DPKG, RootHide Patcher, E6 or E8.
public struct DEBRoutingPolicy: Sendable {
    public init() {}

    public func decide(jobIdentifier: String, evidence: DEBInspectionEvidence,
                       device: DeviceEnvironmentSnapshot, settings: DEBInstallationPolicySettings,
                       conversionOutcome: DEBConversionRouteOutcome = .notAttempted,
                       convertedEvidence: DEBInspectionEvidence? = nil,
                       managedAdmission: ManagedPackageAdmissionEvidence? = nil) -> DEBRoutingDecision {
        let type = evidence.businessType
        func result(_ action: DEBRoutingAction, _ owner: PackageInstallationOwner, _ reason: DEBRoutingReason,
                    _ notes: [String] = [], conversion: Bool = false, artifactSHA256: String? = nil) -> DEBRoutingDecision {
            .init(settingsSnapshot: settings, jobIdentifier: jobIdentifier, sourceSHA256: evidence.provenance.sourceSHA256,
                  executionArtifactSHA256: artifactSHA256 ?? evidence.provenance.sourceSHA256,
                  businessType: type, integrity: evidence.integrity, packageLayout: evidence.layout,
                  deviceEnvironment: device.environment, action: action, installationOwner: owner,
                  reason: reason, conversionRequired: conversion, diagnostics: notes + evidence.diagnostics)
        }
        func unknownDecision() -> DEBRoutingDecision {
            result(.manualReview, .unassigned, .businessTypeUnresolved,
                   ["E1 尚未可靠区分 Plugin/Software；未知类型不得自动交 DPKG 或 Managed。旧 unknownDEBToDPKG 设置仅保留迁移兼容，不再覆盖识别不确定性。"])
        }
        if evidence.integrity == .invalid {
            return result(.stop, .unassigned, .invalidIntegrity, ["DEB 结构无效，不允许 DPKG 或 Managed 接管。"])
        }
        if evidence.integrity == .requiresDeepValidation {
            return result(.manualReview, .unassigned, .integrityUnresolved, ["完整性证据未闭合；不得将验证不确定等同于非完整插件。"])
        }
        if evidence.integrity == .complete || evidence.integrity == .incompleteUsable {
            guard Self.hasTrustedEvidence(evidence) else {
                return result(.manualReview, .unassigned, .integrityUnresolved,
                              ["E1 DEB Evidence 缺少有效 SHA-256、来源路径、验证器身份或 Evidence Digest；禁止据此路由。"])
            }
        }
        if type == .mixed {
            return result(.manualReview, .unassigned, .mixedBusinessType, ["Mixed 包不套用 Plugin/Software 开关，不自动转换、安装或接管。"])
        }
        if device.hasConflict || device.environment == .unknown {
            return result(.manualReview, .unassigned, .environmentUnknownOrConflicting, ["设备环境未知或证据冲突，暂不选择安装执行者。"])
        }

        let complete = evidence.integrity == .complete
        if complete {
            guard evidence.hasControlArchive, evidence.hasPayloadArchive,
                  evidence.packageIdentifier?.isEmpty == false, evidence.version?.isEmpty == false else {
                return result(.stop, .unassigned, .invalidIntegrity, ["完整 DEB 缺少必要 Control/Payload/包身份字段。"])
            }
            if type == .unknown { return unknownDecision() }
            guard evidence.layout != .unknown && evidence.layout != .mixed else {
                return result(.manualReview, .unassigned, .unsupportedLayout, ["完整 DEB 的环境布局未知或混合，不能直接交给 DPKG。"])
            }
            if isCompatible(evidence.layout, device.environment) {
                return result(.installOriginalWithDPKG, .dpkgPackage, .completeAndEnvironmentCompatible,
                              ["完整且环境兼容：固定交系统 DPKG；InjectManager 不接管文件所有权。"])
            }
            if conversionOutcome == .validatedSuccess {
                guard let convertedEvidence,
                      convertedEvidence.integrity == .complete,
                      isCompatible(convertedEvidence.layout, device.environment),
                      convertedEvidence.packageIdentifier == evidence.packageIdentifier,
                      convertedEvidence.version == evidence.version,
                      convertedEvidence.provenance.validator == "InjectManager.DEBIntegrityInspector",
                      convertedEvidence.evidenceDigest == convertedEvidence.calculatedEvidenceDigest,
                      let convertedHash = convertedEvidence.provenance.sourceSHA256,
                      Self.isSHA256(convertedHash), convertedEvidence.provenance.sourceByteCount > 0 else {
                    return result(.stop, .unassigned, .invalidIntegrity,
                                  ["E2 转换产物未通过完整 DEB 复验、目标布局或包身份一致性检查；不得安装转换产物或回退接管。"])
                }
                return result(.installConvertedDEBWithDPKG, .dpkgPackage, .convertedArtifactValidated,
                              ["转换产物已重新验证为完整 DEB，包名/版本保持一致且布局匹配目标环境；交给 DPKG 安装。"],
                              artifactSHA256: convertedHash)
            }
            switch conversionOutcome {
            case .unsupported:
                return result(.stop, .unassigned, .conversionUnsupported,
                              ["E2 已明确判定当前 DEB/转换方向不受支持；停止，不视为转换失败，不进入 Patcher 或 Managed Fallback。"])
            case .executionUnavailable:
                return result(.stop, .unassigned, .conversionExecutionUnavailable,
                              ["E2 转换执行能力当前不可用或尚未实现；停止等待能力就绪，不伪造 definitiveFailure，不进入 Managed Fallback。"])
            case .outputRejectedByIntegrity:
                return result(.stop, .unassigned, .conversionOutputRejected,
                              ["E2 输出未通过完整性/身份复验；安全拒绝，不允许以原始 DEB 进入 Managed Fallback。"])
            case .timeout:
                return result(.stop, .unassigned, .conversionTimedOut,
                              ["E2 执行超时；停止并保留任务证据，不视为确定转换失败。"])
            case .cancelled:
                return result(.stop, .unassigned, .conversionCancelled,
                              ["E2 执行已取消；停止，不触发任何失败回退。"])
            case .crashed, .indeterminate:
                return result(.manualReview, .unassigned, .conversionOutcomeUncertain,
                              ["E2 未形成可确认的成功或确定失败结果；不触发 Patcher/Managed 回退，等待恢复或人工处理。"])
            case .notAttempted, .validatedSuccess, .definitiveFailure:
                break
            }
            let conversionFailed = conversionOutcome == .definitiveFailure
            if conversionFailed {
                switch type {
                case .software:
                    if settings.completeSoftwareConversionFailureToRootHidePatcher {
                        return result(.handoffOriginalToRootHidePatcher, .dpkgPackage,
                                      .completeSoftwareConversionFailedPatcherEnabled,
                                      ["E2 转换失败；按设置将原始 DEB 交给 RootHide Patcher，InjectManager 不接管安装结果。"])
                    }
                    return result(.stop, .unassigned, .completeSoftwareConversionFailedPatcherDisabled,
                                  ["E2 转换失败且 Patcher 回退开关关闭，停止。"])
                case .plugin:
                    if settings.completePluginConversionFailureToManaged {
                        return managedDecision(jobIdentifier: jobIdentifier, evidence: evidence, device: device,
                            admission: managedAdmission, settings: settings, enabledReason: .completePluginConversionFailedManagedEnabled,
                            failedReason: .managedAdmissionInsufficient, notes: ["完整插件 DEB 转换失败，进入 Managed 准入；不是自动接管。"])
                    }
                    return result(.stop, .unassigned, .completePluginConversionFailedManagedDisabled,
                                  ["完整插件 DEB 转换失败且自身安装开关关闭，停止。"])
                case .unknown:
                    return unknownDecision()
                case .mixed:
                    return result(.manualReview, .unassigned, .mixedBusinessType)
                }
            }
            return result(.convertWholeDEBWithE2, .dpkgPackage, .completeEnvironmentMismatch,
                          ["完整 DEB 环境不兼容，交由 E2 尝试整包转换；转换成功后仍固定交 DPKG。"], conversion: true)
        }

        // incompleteUsable: plugin identity enters Managed admission; software is not a
        // plugin and must not be routed through either Managed or the complete-DEB DPKG lane.
        switch type {
        case .plugin:
            // Incomplete plugin DEBs belong to the InjectManager Managed admission lane.
            // Legacy preference fields remain Codable for settings migration only; they no
            // longer change the installer owner or route an incomplete plugin to DPKG.
            return managedDecision(jobIdentifier: jobIdentifier, evidence: evidence, device: device,
                admission: managedAdmission, settings: settings, enabledReason: .incompletePluginManagedEnabled,
                failedReason: .managedAdmissionInsufficient,
                notes: ["非完整插件 DEB 固定进入 Managed 准入；必须经过载荷完整性、Plist 配对、路径归属和用户确认。"])
        case .software:
            return result(.stop, .unassigned, .incompleteSoftwareDPKGDisabled,
                          ["非完整软件 DEB 不属于插件 Managed 线路，也不作为完整 DEB 交给 DPKG；停止并保留输入证据。"])
        case .unknown:
            return unknownDecision()
        case .mixed:
            return result(.manualReview, .unassigned, .mixedBusinessType)
        }

    }

    private func managedDecision(jobIdentifier: String, evidence: DEBInspectionEvidence,
                                 device: DeviceEnvironmentSnapshot, admission: ManagedPackageAdmissionEvidence?,
                                 settings: DEBInstallationPolicySettings,
                                 enabledReason: DEBRoutingReason, failedReason: DEBRoutingReason,
                                 notes: [String]) -> DEBRoutingDecision {
        guard let admission else {
            return .init(settingsSnapshot: settings, jobIdentifier: jobIdentifier, sourceSHA256: evidence.provenance.sourceSHA256,
                businessType: evidence.businessType, integrity: evidence.integrity, packageLayout: evidence.layout,
                deviceEnvironment: device.environment, action: .managedPackageAdmissionRequired,
                installationOwner: .unassigned, reason: enabledReason,
                diagnostics: notes + ["尚未提供完整 Managed 准入证据；当前只是准入候选，不是 Managed Package，也未形成安装授权。"])
        }
        guard admission.isEligible else {
            return .init(settingsSnapshot: settings, jobIdentifier: jobIdentifier, sourceSHA256: evidence.provenance.sourceSHA256,
                businessType: evidence.businessType, integrity: evidence.integrity, packageLayout: evidence.layout,
                deviceEnvironment: device.environment, action: .stop, installationOwner: .unassigned,
                reason: failedReason, diagnostics: notes + admission.failedRequirements + admission.diagnostics)
        }
        return .init(settingsSnapshot: settings, jobIdentifier: jobIdentifier, sourceSHA256: evidence.provenance.sourceSHA256,
            businessType: evidence.businessType, integrity: evidence.integrity, packageLayout: evidence.layout,
            deviceEnvironment: device.environment, action: .managedPackageInstallCandidate,
            installationOwner: .unassigned, reason: .managedAdmissionPassed,
            diagnostics: notes + ["准入检查通过；仍须由 E6 安装、验证并生成可信 Receipt，之后 E8 才能登记 Managed Package。"] + admission.diagnostics)
    }

    private static func isSHA256(_ value: String) -> Bool {
        value.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private static func hasTrustedEvidence(_ evidence: DEBInspectionEvidence) -> Bool {
        guard evidence.provenance.validator == "InjectManager.DEBIntegrityInspector",
              let digest = evidence.provenance.sourceSHA256, isSHA256(digest),
              evidence.provenance.sourceByteCount > 0,
              evidence.provenance.sourceStandardizedPath?.hasPrefix("/") == true,
              evidence.evidenceDigest == evidence.calculatedEvidenceDigest else { return false }
        return true
    }

    private func isCompatible(_ layout: DEBPackageLayout, _ environment: DeviceEnvironmentKind) -> Bool {
        switch (layout, environment) {
        case (.rootless, .rootless), (.rootHide, .rootHide), (.rootful, .rootful): return true
        default: return false
        }
    }
}
