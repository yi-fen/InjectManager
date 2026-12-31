import Foundation

public struct E2SharedBusinessContext: Sendable {
    public let summary: String
    public let sourceRecordIDs: [String]
    public init(summary: String, sourceRecordIDs: [String]) {
        self.summary = summary; self.sourceRecordIDs = sourceRecordIDs
    }
}

/// Builds E2-owned envelopes from sealed E1 package facts and canonical BIC reports.
/// It never reparses Mach-O, executes package scripts, mutates the DEB, or invokes a converter.
public struct E2ProductionEvidenceProvider: Sendable {
    public static let validatorVersion = "InjectManager.E2ProductionEvidenceProvider/1"
    private let machORequirements = BinaryIntelligenceCapabilityCatalog.machOCanonicalCapabilities
    private let objectiveCRequirements = BinaryIntelligenceCapabilityCatalog.objectiveCCanonicalCapabilities
    private let bicEvidence: E2ConversionBinaryEvidenceUseCase?
    private let sharedBusinessData: BusinessDataDomainReader?

    public init(bicEvidence: E2ConversionBinaryEvidenceUseCase? = nil,
                sharedBusinessData: BusinessDataDomainReader? = nil) {
        self.bicEvidence = bicEvidence
        self.sharedBusinessData = sharedBusinessData
    }

    /// E2 reads the canonical BIC store itself, then combines it with the complete published
    /// business-data view. It does not repeat E1 parsing or invoke a converter.
    public func prepareBinaryEvidence(manifest: E1InputBatchManifest,
                                      analysis: E1PackageAnalysisResult,
                                      source: DEBInspectionEvidence,
                                      now: Date = .now) async throws -> E2BinaryEvidenceEnvelope? {
        guard source.provenance.sourceSHA256 != nil else { return nil }
        guard let bicEvidence, let sharedBusinessData else {
            return binaryEvidence(manifest: manifest, analysis: analysis, source: source, now: now)
        }
        let sharedContext = try await Self.readRelevantSharedBusinessData(using: sharedBusinessData,
            manifest: manifest, expectedAnalysis: analysis)

        var canonicalReports: [String: BinaryEvidenceReport] = [:]
        for component in source.components {
            guard let digest = component.sha256, digest.count == 64 else { continue }
            let records = try await bicEvidence.readAllEvidence(contentSHA256: digest, now: now)
            for record in records.sorted(by: { $0.analyzedAt < $1.analyzedAt }) {
                guard record.freshnessMode == .identityValidated,
                      record.contentSHA256.caseInsensitiveCompare(digest) == .orderedSame,
                      let stored = try? JSONDecoder().decode(BinaryEvidenceReport.self, from: record.payload),
                      stored.contentSHA256?.caseInsensitiveCompare(digest) == .orderedSame else { continue }
                // Rebind only request-local labels; canonical technical facts remain byte-identity bound.
                let report = BinaryEvidenceReport(schemaVersion: stored.schemaVersion,
                    inputID: component.relativePath, relativePath: component.relativePath, byteCount: component.byteCount,
                    contentSHA256: stored.contentSHA256, origin: stored.origin, confidence: stored.confidence,
                    sliceCount: stored.sliceCount, architectures: stored.architectures, isUniversal: stored.isUniversal,
                    slices: stored.slices, diagnostics: stored.diagnostics, analyzerVersion: stored.analyzerVersion,
                    availableCapabilities: stored.availableCapabilities, unavailableCapabilities: stored.unavailableCapabilities)
                if let existing = canonicalReports[digest] {
                    var slicesByArchitecture: [String: BinarySliceEvidence] = [:]
                    for slice in existing.slices + report.slices {
                        if let old = slicesByArchitecture[slice.architecture] {
                            if old.sections.count < slice.sections.count {
                                slicesByArchitecture[slice.architecture] = slice
                            }
                        } else {
                            slicesByArchitecture[slice.architecture] = slice
                        }
                    }
                    let mergedSlices = slicesByArchitecture.values.sorted { $0.architecture < $1.architecture }
                    canonicalReports[digest] = BinaryEvidenceReport(schemaVersion: max(existing.schemaVersion, report.schemaVersion),
                        inputID: component.relativePath, relativePath: component.relativePath, byteCount: component.byteCount,
                        contentSHA256: digest, origin: report.origin, confidence: existing.confidence,
                        sliceCount: mergedSlices.count, architectures: Array(Set(existing.architectures + report.architectures)).sorted(),
                        isUniversal: existing.isUniversal || report.isUniversal, slices: mergedSlices,
                        diagnostics: Array(Set(existing.diagnostics + report.diagnostics)).sorted(),
                        analyzerVersion: existing.analyzerVersion == report.analyzerVersion ? report.analyzerVersion :
                            [existing.analyzerVersion, report.analyzerVersion].sorted().joined(separator: "+"),
                        availableCapabilities: existing.availableCapabilities.union(report.availableCapabilities),
                        unavailableCapabilities: existing.unavailableCapabilities.union(report.unavailableCapabilities))
                } else { canonicalReports[digest] = report }
            }
        }
        let base = binaryEvidence(manifest: manifest, analysis: analysis, source: source,
                                  evidenceOverrides: canonicalReports, now: now)
        guard let base else { return nil }
        let sharedSummary = sharedContext.summary
        return E2BinaryEvidenceEnvelope(installJobIdentifier: base.installJobIdentifier,
            inputManifestDigest: base.inputManifestDigest, e1EvidenceDigest: base.e1EvidenceDigest,
            sourceSHA256: base.sourceSHA256, analyzerVersion: base.analyzerVersion,
            analyzerSchemaVersion: base.analyzerSchemaVersion,
            evidenceDigest: SHA256Digest.hex(Data((base.evidenceDigest + "\u{1f}" + sharedSummary).utf8)),
            machOCoverage: base.machOCoverage, objectiveCCoverage: base.objectiveCCoverage,
            analyzedComponentCount: base.analyzedComponentCount, unresolvedComponentCount: base.unresolvedComponentCount,
            findings: base.findings + [sharedSummary], generatedAt: now)
    }

    /// E2 consumes only business facts required by its own preflight: the sealed E1
    /// analysis and the latest E7 environment profile. It deliberately does not bulk-read
    /// unrelated E3/E4/E5/E6/E8/E9 datasets or count records as a substitute for reuse.
    static func readRelevantSharedBusinessData(using reader: BusinessDataDomainReader,
                                               manifest: E1InputBatchManifest,
                                               expectedAnalysis: E1PackageAnalysisResult) async throws -> E2SharedBusinessContext {
        guard let manifestDigest = manifest.evidenceDigest else { throw SharedBusinessDataError.invalidContract }
        let e1Rows = try await reader.read(SharedBusinessDataQuery(requester: .e2Conversion,
            owner: .e1InputProcessing, kind: .inputAnalysis, entityID: manifest.batchIdentifier, limit: 1))
        guard let e1Row = e1Rows.first,
              e1Row.provenance.correlationID == manifest.batchIdentifier,
              let publishedAnalysis = try? JSONDecoder.businessDataDecoder.decode(E1PackageAnalysisResult.self, from: e1Row.payload),
              publishedAnalysis.batchIdentifier == manifest.batchIdentifier,
              publishedAnalysis.inputManifestDigest?.caseInsensitiveCompare(manifestDigest) == .orderedSame,
              publishedAnalysis == expectedAnalysis else {
            throw SharedBusinessDataError.invalidContract
        }
        let environmentRows = try await reader.read(SharedBusinessDataQuery(requester: .e2Conversion,
            owner: .e7EnvironmentManagement, kind: .environmentProfile, entityID: "current", limit: 1))
        let environmentDescription: String
        if let environmentRow = environmentRows.first,
           let profile = try? JSONDecoder.businessDataDecoder.decode(EnvironmentInjectionProfile.self, from: environmentRow.payload) {
            environmentDescription = "E7 环境快照 revision=\(environmentRow.revision)，capturedAt=\(Int(profile.capturedAt.timeIntervalSince1970))；E2 仅消费环境事实，不代替 E7 作兼容结论。"
        } else {
            environmentDescription = "当前没有可用的 E7 已发布环境快照；E2 不自行识别环境，后续路由仍须由 E7 完成。"
        }
        let sourceIDs = [e1Row.id] + environmentRows.map(\.id)
        return E2SharedBusinessContext(summary: "E2 已复用 E1 已发布分析 revision=\(e1Row.revision)，未重复执行 E1 分析；共享来源=\(sourceIDs.joined(separator: ","))。\(environmentDescription)",
            sourceRecordIDs: sourceIDs)
    }

    /// Retained for diagnostics/migration tooling only. Production E2 preflight must use
    /// readRelevantSharedBusinessData and never fan out across all nine domains.
    static func sharedBusinessDataQueries(manifest: E1InputBatchManifest) -> [SharedBusinessDataQuery] {
        [SharedBusinessDataQuery(requester: .e2Conversion, owner: .e1InputProcessing,
            kind: .inputAnalysis, entityID: manifest.batchIdentifier, limit: 1),
         SharedBusinessDataQuery(requester: .e2Conversion, owner: .e7EnvironmentManagement,
            kind: .environmentProfile, entityID: "current", limit: 1)]
    }
    public func packageEvidence(manifest: E1InputBatchManifest,
                                analysis: E1PackageAnalysisResult, source: DEBInspectionEvidence,
                                now: Date = .now) -> E2PackageEvidenceEnvelope? {
        guard isSourceBound(manifest: manifest, analysis: analysis, source: source),
              let sourceHash = source.provenance.sourceSHA256,
              let e1Digest = source.evidenceDigest else { return nil }

        let paths = source.payloadPaths
        let normalized = paths.map { $0.hasPrefix("./") ? String($0.dropFirst(2)) : $0 }
        let pathSet = Set(normalized)
        let pathsSafe = !normalized.isEmpty && pathSet.count == normalized.count && normalized.allSatisfy(Self.isSafeRelativePath)
        let hasVarJB = normalized.contains { $0 == "var/jb" || $0.hasPrefix("var/jb/") }
        let hasRootPaths = normalized.contains { path in ["Library/", "usr/", "Applications/", "System/", "bin/", "sbin/", "etc/"].contains { path.hasPrefix($0) } }
        let layout: E2PayloadLayoutKind = {
            if normalized.isEmpty { return .metadataOnly }
            if hasVarJB && hasRootPaths { return .mixedVarJBAndRootFilesystem }
            if hasVarJB { return .pureVarJB }
            if hasRootPaths { return .rootFilesystemOnly }
            return .unknown
        }()

        let findings = source.semanticFindings
        var unsupported: [String] = []
        let relationshipFindings = findings.filter { $0.hasPrefix("control-relationship:") }
        if !relationshipFindings.isEmpty {
            unsupported += relationshipFindings.map { "依赖/冲突关系已解析但尚未完成目标环境语义求解：\($0)" }
        }
        let scripts = findings.filter { $0.hasPrefix("maintainer-script:") }
        if !scripts.isEmpty {
            unsupported += scripts.map { "维护脚本只完成识别，尚未完成转换语义审查：\($0)" }
        }
        let specialControl = findings.filter { $0.hasPrefix("control-special-file:") }
        if !specialControl.isEmpty {
            unsupported += specialControl.map { "Control 特殊元数据尚未完成目标环境语义审查：\($0)" }
        }
        let hasSymlink = source.components.contains { $0.kind == .symlink }
        if hasSymlink { unsupported.append("Payload 含符号链接；E2 尚未完成目标环境链接语义审查。") }
        if !pathsSafe { unsupported.append("Payload 路径映射存在空路径、重复路径或不安全相对路径。") }
        if layout == .unknown || layout == .metadataOnly { unsupported.append("Payload 安装布局无法确定。") }
        if source.architecture == "all" && source.components.contains(where: { $0.binaryEvidence != nil }) {
            unsupported.append("Architecture=all 但 Payload 含 Mach-O；需要人工确认架构声明与二进制内容的一致性。")
        }

        let controlReviewed = source.hasControlArchive && source.provenance.controlSHA256.map(Self.isSHA256) == true &&
            findings.contains(where: { $0 == "Package 名称语法通过" }) &&
            findings.contains(where: { $0 == "Version 字段语法通过" }) &&
            findings.contains(where: { $0 == "Architecture 为单一二进制架构标识" })
        let dependenciesReviewed = relationshipFindings.isEmpty
        let scriptsReviewed = scripts.isEmpty
        let metadataReviewed = !hasSymlink && specialControl.isEmpty
        return E2PackageEvidenceEnvelope(installJobIdentifier: manifest.installJobIdentifier,
            inputManifestDigest: manifest.evidenceDigest ?? "", e1EvidenceDigest: e1Digest,
            sourceSHA256: sourceHash, validatorVersion: Self.validatorVersion, payloadLayout: layout,
            controlMetadataReviewed: controlReviewed, dependencySemanticsReviewed: dependenciesReviewed,
            maintainerScriptsReviewed: scriptsReviewed, payloadPathMappingReviewed: pathsSafe,
            filesystemMetadataReviewed: metadataReviewed, unsupportedFindings: unsupported, assessedAt: now)
    }

    public func binaryEvidence(manifest: E1InputBatchManifest, analysis: E1PackageAnalysisResult,
                               source: DEBInspectionEvidence, evidenceOverrides: [String: BinaryEvidenceReport] = [:], now: Date = .now) -> E2BinaryEvidenceEnvelope? {
        guard isSourceBound(manifest: manifest, analysis: analysis, source: source),
              let sourceHash = source.provenance.sourceSHA256,
              let e1Digest = source.evidenceDigest else { return nil }
        let binaryComponents = source.components.filter {
            [.machO, .dynamicLibrary, .frameworkBinary, .executable].contains($0.kind)
        }.sorted { $0.relativePath < $1.relativePath }
        let reports = binaryComponents.compactMap { component -> BinaryEvidenceReport? in
            let report = component.sha256.flatMap { evidenceOverrides[$0.lowercased()] } ?? component.binaryEvidence
            guard let report,
                  report.relativePath == component.relativePath,
                  report.byteCount == component.byteCount,
                  let componentHash = component.sha256,
                  report.contentSHA256?.caseInsensitiveCompare(componentHash) == .orderedSame else { return nil }
            return report
        }
        let reportFacts = reports.compactMap(Self.canonicalReportFacts)
        let digestFailures = reports.count - reportFacts.count
        let unresolved = binaryComponents.count - reports.count + digestFailures
        let trustedReports = reports.count - digestFailures
        let machoComplete = !binaryComponents.isEmpty && unresolved == 0 && trustedReports > 0 && reports.allSatisfy {
            machORequirements.isSubset(of: $0.availableCapabilities)
        }
        let objectiveCComplete = !binaryComponents.isEmpty && unresolved == 0 && trustedReports > 0 && reports.allSatisfy {
            objectiveCRequirements.isSubset(of: $0.availableCapabilities)
        }
        let machoCoverage: E2AnalysisCoverage = binaryComponents.isEmpty ? .notRequested :
            (machoComplete ? .completeForDeclaredRequirements : (reports.isEmpty ? .unavailable : .partial))
        let objectiveCCoverage: E2AnalysisCoverage = binaryComponents.isEmpty ? .notRequested :
            (objectiveCComplete ? .completeForDeclaredRequirements : (reports.isEmpty ? .unavailable : .partial))
        let facts = reportFacts.sorted().joined(separator: "\n")
        let analyzerDigest = SHA256Digest.hex(Data(("E2-BIC-PRODUCTION-1\u{1f}" + facts).utf8))
        let analyzerVersions = Set(reports.map(\.analyzerVersion)).sorted()
        let analyzerVersion = analyzerVersions.isEmpty ? "BIC-unavailable" : analyzerVersions.joined(separator: "+")
        let schema = reports.map(\.schemaVersion).max() ?? BinaryEvidenceReport.currentSchemaVersion
        let findings = binaryComponents.compactMap { component -> String? in
            let report = component.sha256.flatMap { evidenceOverrides[$0.lowercased()] } ?? component.binaryEvidence
            guard let report,
                  report.relativePath == component.relativePath,
                  report.byteCount == component.byteCount,
                  let componentHash = component.sha256,
                  report.contentSHA256?.caseInsensitiveCompare(componentHash) == .orderedSame else {
                return "缺少或身份不匹配的 BIC 报告：\(component.relativePath)"
            }
            let missingMachO = machORequirements.subtracting(report.availableCapabilities).map(\.rawValue).sorted()
            let missingObjC = objectiveCRequirements.subtracting(report.availableCapabilities).map(\.rawValue).sorted()
            var parts: [String] = []
            if !missingMachO.isEmpty { parts.append("Mach-O 缺少能力：" + missingMachO.joined(separator: ",")) }
            if !missingObjC.isEmpty { parts.append("Objective-C 缺少能力：" + missingObjC.joined(separator: ",")) }
            if !report.unavailableCapabilities.isEmpty {
                parts.append("BIC 明确不可用：" + report.unavailableCapabilities.map(\.rawValue).sorted().joined(separator: ","))
            }
            return parts.isEmpty ? nil : "\(component.relativePath)：" + parts.joined(separator: "；")
        }.sorted()
        let finalFindings = findings + (digestFailures > 0 ? ["BIC 报告规范化摘要计算失败，相关组件保持未解决。"] : [])
        return E2BinaryEvidenceEnvelope(installJobIdentifier: manifest.installJobIdentifier,
            inputManifestDigest: manifest.evidenceDigest ?? "", e1EvidenceDigest: e1Digest,
            sourceSHA256: sourceHash, analyzerVersion: analyzerVersion, analyzerSchemaVersion: schema,
            evidenceDigest: analyzerDigest, machOCoverage: machoCoverage, objectiveCCoverage: objectiveCCoverage,
            analyzedComponentCount: trustedReports, unresolvedComponentCount: unresolved,
            findings: finalFindings, generatedAt: now)
    }

    private func isSourceBound(manifest: E1InputBatchManifest, analysis: E1PackageAnalysisResult,
                               source: DEBInspectionEvidence) -> Bool {
        guard manifest.schemaVersion == 3, manifest.hasValidEvidenceDigest(),
              analysis.installJobIdentifier == manifest.installJobIdentifier,
              analysis.batchIdentifier == manifest.batchIdentifier,
              analysis.inputManifestDigest == manifest.evidenceDigest,
              source.integrity == .complete, source.hasControlArchive, source.hasPayloadArchive,
              source.evidenceDigest == source.calculatedEvidenceDigest,
              let hash = source.provenance.sourceSHA256, Self.isSHA256(hash),
              let e1Digest = source.evidenceDigest, Self.isSHA256(e1Digest),
              let entry = manifest.files.first(where: { $0.kind == .deb && $0.sha256.lowercased() == hash.lowercased() && $0.byteCount == source.provenance.sourceByteCount }) else { return false }
        return analysis.inputs.contains { $0.kind == .deb && $0.stagedRelativePath == entry.relativePath && $0.debEvidence == source && $0.diagnostics == source.diagnostics }
    }

    private struct CanonicalBinaryReport: Encodable {
        let schemaVersion: Int
        let inputID: String
        let relativePath: String
        let byteCount: UInt64
        let contentSHA256: String?
        let origin: EvidenceOrigin
        let confidence: EvidenceConfidence
        let sliceCount: Int
        let architectures: [String]
        let isUniversal: Bool
        let slices: [BinarySliceEvidence]
        let diagnostics: [String]
        let analyzerVersion: String
        let availableCapabilities: [String]
        let unavailableCapabilities: [String]
    }

    private static func canonicalReportFacts(_ report: BinaryEvidenceReport) -> String? {
        let canonical = CanonicalBinaryReport(schemaVersion: report.schemaVersion, inputID: report.inputID,
            relativePath: report.relativePath, byteCount: report.byteCount, contentSHA256: report.contentSHA256,
            origin: report.origin, confidence: report.confidence, sliceCount: report.sliceCount,
            architectures: report.architectures.sorted(), isUniversal: report.isUniversal,
            slices: report.slices, diagnostics: report.diagnostics.sorted(), analyzerVersion: report.analyzerVersion,
            availableCapabilities: report.availableCapabilities.map(\.rawValue).sorted(),
            unavailableCapabilities: report.unavailableCapabilities.map(\.rawValue).sorted())
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(canonical) else { return nil }
        return SHA256Digest.hex(data)
    }

    private static func isSafeRelativePath(_ path: String) -> Bool {
        !path.isEmpty && !path.hasPrefix("/") && !path.contains("\\") &&
        !path.split(separator: "/", omittingEmptySubsequences: false).contains(where: { $0.isEmpty || $0 == "." || $0 == ".." })
    }
    private static func isSHA256(_ value: String) -> Bool {
        value.count == 64 && value.allSatisfy(\.isHexDigit)
    }
}
