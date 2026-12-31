import Foundation

import InjectManagerArchiveBridgeC

/// DEB archive validator. It validates the complete ar -> compression -> tar -> control chain.
/// It never executes maintainer scripts and never writes package payload to device paths.
public struct DEBPayloadExtractionResult: Sendable {
    public let extractionRoot: URL
    public let components: [E1PayloadComponentEvidence]
    public let payloadPaths: [String]
    public let sourceSHA256: String
    public let extractedByteCount: UInt64
}

public enum DEBPayloadExtractionError: Error, LocalizedError, Equatable {
    case untrustedEvidence, sourceChanged, evidenceMismatch, maintainerScriptsUnsupported
    case destinationAlreadyExists, unsafeDestination, payloadMemberMissing, entryLimitExceeded
    case symlinksUnsupported, unsafePayloadPath(String), duplicatePayloadPath(String)
    case expandedSizeExceeded, extractedDigestMismatch(String)
    public var errorDescription: String? {
        switch self {
        case .untrustedEvidence: return "DEB 缺少可信、封存的插件 Payload 证据。"
        case .sourceChanged: return "DEB 在验证或提取期间发生变化。"
        case .evidenceMismatch: return "重新验证的 DEB 身份与 E1 证据不一致。"
        case .maintainerScriptsUnsupported: return "该 DEB 含维护脚本；Managed 安装不会执行或模拟这些脚本，因此拒绝接管。"
        case .destinationAlreadyExists: return "Payload 提取目标必须是全新目录。"
        case .unsafeDestination: return "Payload 提取目标目录不安全。"
        case .payloadMemberMissing: return "DEB 缺少 data.tar Payload。"
        case .entryLimitExceeded: return "DEB Payload 条目超过 Managed 提取上限。"
        case .symlinksUnsupported: return "DEB Payload 含符号链接；当前 E6 Managed 部署只支持普通文件。"
        case .unsafePayloadPath(let path): return "DEB Payload 路径不安全：\(path)"
        case .duplicatePayloadPath(let path): return "DEB Payload 提取路径重复：\(path)"
        case .expandedSizeExceeded: return "DEB Payload 解压大小超过限制。"
        case .extractedDigestMismatch(let path): return "提取文件摘要不匹配：\(path)"
        }
    }
}

public struct DEBArchiveValidator: DEBDeepInspecting, Sendable {
    public struct Limits: Sendable {
        public let maxPackageBytes: UInt64
        public let maxExpandedBytes: UInt64
        public let maxEntries: Int
        public let maxSingleMemberBytes: UInt64
        public let maxCompressionRatio: UInt64
        public init(maxPackageBytes: UInt64 = 512 * 1024 * 1024,
                    maxExpandedBytes: UInt64 = 1024 * 1024 * 1024, maxEntries: Int = 100_000,
                    maxSingleMemberBytes: UInt64 = 512 * 1024 * 1024, maxCompressionRatio: UInt64 = 200) {
            self.maxPackageBytes = maxPackageBytes; self.maxExpandedBytes = maxExpandedBytes
            self.maxEntries = maxEntries; self.maxSingleMemberBytes = maxSingleMemberBytes
            self.maxCompressionRatio = maxCompressionRatio
        }
    }
    private let limits: Limits
    private let binaryEvidenceProvider: (any BinaryEvidenceProviding)?
    public init(limits: Limits = .init(), binaryCore: (any BinaryIntelligencePort)? = nil) {
        self.limits = limits; self.binaryEvidenceProvider = binaryCore
    }
    public init(limits: Limits = .init(), binaryEvidenceProvider: any BinaryEvidenceProviding) {
        self.limits = limits; self.binaryEvidenceProvider = binaryEvidenceProvider
    }

    /// Revalidates the exact staged DEB and extracts only its data.tar payload into a fresh,
    /// caller-owned staging directory. Control scripts are never extracted or executed.
    /// Symlinks and non-regular payload entries are rejected by the current Managed payload
    /// admission policy. This format restriction is independent of which Application use case
    /// invokes the shared Persona99 Execution Core.
    public func extractVerifiedPluginPayload(from url: URL, expectedEvidence: DEBInspectionEvidence,
                                             to destinationRoot: URL) async throws -> DEBPayloadExtractionResult {
        guard expectedEvidence.integrity == .complete || expectedEvidence.integrity == .incompleteUsable,
              expectedEvidence.businessType == .plugin, expectedEvidence.hasPayloadArchive,
              let expectedHash = expectedEvidence.provenance.sourceSHA256,
              expectedHash.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              expectedEvidence.evidenceDigest == expectedEvidence.calculatedEvidenceDigest else {
            throw DEBPayloadExtractionError.untrustedEvidence
        }
        let current = try SHA256Digest.fileHex(at: url)
        guard current.digest.caseInsensitiveCompare(expectedHash) == .orderedSame,
              current.byteCount == expectedEvidence.provenance.sourceByteCount else {
            throw DEBPayloadExtractionError.sourceChanged
        }
        // E1 already performed the authoritative DEB/container, Control, Payload, component
        // and business classification analysis. E6 must not run deeplyInspect() again here.
        // Re-bind the immutable source bytes and the exact data.tar member to E1's sealed
        // evidence, then verify extracted paths/component hashes without re-classification.
        guard let expectedPayloadDigest = expectedEvidence.provenance.payloadArchiveSHA256,
              expectedPayloadDigest.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              let expectedPayloadMember = expectedEvidence.provenance.payloadMemberName,
              !expectedPayloadMember.isEmpty else {
            throw DEBPayloadExtractionError.untrustedEvidence
        }
        if expectedEvidence.semanticFindings.contains(where: { $0.hasPrefix("maintainer-script:") }) {
            throw DEBPayloadExtractionError.maintainerScriptsUnsupported
        }
        guard !FileManager.default.fileExists(atPath: destinationRoot.path) else {
            throw DEBPayloadExtractionError.destinationAlreadyExists
        }
        try FileManager.default.createDirectory(at: destinationRoot, withIntermediateDirectories: false)
        let rootValues = try destinationRoot.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard rootValues.isDirectory == true, rootValues.isSymbolicLink != true else {
            throw DEBPayloadExtractionError.unsafeDestination
        }
        do {
            let bytes = try Data(contentsOf: url, options: [.mappedIfSafe])
            let members = try parseAR(bytes)
            let payloadMembers = members.filter { isCoreMember($0.name, base: "data.tar") }
            guard payloadMembers.count == 1, let payload = payloadMembers.first,
                  payload.name == expectedPayloadMember,
                  SHA256Digest.hex(payload.data) == expectedPayloadDigest else {
                throw DEBPayloadExtractionError.evidenceMismatch
            }
            let payloadBytes = try decompress(payload.data, named: payload.name)
            let entries = try parseTar(payloadBytes)
            guard entries.count <= 20_000 else { throw DEBPayloadExtractionError.entryLimitExceeded }
            guard !entries.contains(where: { $0.kind == .symlink }) else {
                throw DEBPayloadExtractionError.symlinksUnsupported
            }
            guard entries.map(\.path).sorted() == expectedEvidence.payloadPaths.sorted() else {
                throw DEBPayloadExtractionError.evidenceMismatch
            }
            let entryPaths = entries.map(\.path)
            guard Set(entryPaths).count == entryPaths.count else {
                throw DEBPayloadExtractionError.duplicatePayloadPath("<duplicate tar path>")
            }
            let entryByPath = Dictionary(uniqueKeysWithValues: entries.map { ($0.path, $0) })
            for component in expectedEvidence.components {
                guard let entry = entryByPath[component.relativePath] else {
                    throw DEBPayloadExtractionError.evidenceMismatch
                }
                if component.kind == .directory {
                    guard entry.kind == .directory else { throw DEBPayloadExtractionError.evidenceMismatch }
                } else {
                    guard entry.kind == .file else { throw DEBPayloadExtractionError.evidenceMismatch }
                    if let expectedComponentDigest = component.sha256 {
                        guard SHA256Digest.hex(entry.content) == expectedComponentDigest,
                              UInt64(entry.content.count) == component.byteCount else {
                            throw DEBPayloadExtractionError.extractedDigestMismatch(component.relativePath)
                        }
                    }
                }
            }
            var total: UInt64 = 0
            for entry in entries {
                let relative = entry.path
                guard !relative.isEmpty, !relative.hasPrefix("/"), !relative.contains("\\"),
                      !relative.split(separator: "/", omittingEmptySubsequences: false).contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else {
                    throw DEBPayloadExtractionError.unsafePayloadPath(relative)
                }
                let target = destinationRoot.appendingPathComponent(relative).standardizedFileURL
                guard target.path.hasPrefix(destinationRoot.standardizedFileURL.path + "/") else {
                    throw DEBPayloadExtractionError.unsafePayloadPath(relative)
                }
                if entry.kind == .directory {
                    try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
                    continue
                }
                total += UInt64(entry.content.count)
                guard total <= limits.maxExpandedBytes else { throw DEBPayloadExtractionError.expandedSizeExceeded }
                let parent = target.deletingLastPathComponent()
                try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
                var cursor = destinationRoot.standardizedFileURL
                let parentParts = String(parent.path.dropFirst(cursor.path.count)).split(separator: "/")
                for part in parentParts {
                    cursor.appendPathComponent(String(part))
                    let values = try cursor.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                    guard values.isDirectory == true, values.isSymbolicLink != true else {
                        throw DEBPayloadExtractionError.unsafePayloadPath(relative)
                    }
                }
                guard !FileManager.default.fileExists(atPath: target.path) else {
                    throw DEBPayloadExtractionError.duplicatePayloadPath(relative)
                }
                try entry.content.write(to: target, options: .atomic)
                let digest = try SHA256Digest.fileHex(at: target)
                guard digest.digest == SHA256Digest.hex(entry.content), digest.byteCount == UInt64(entry.content.count) else {
                    throw DEBPayloadExtractionError.extractedDigestMismatch(relative)
                }
            }
            guard !expectedEvidence.components.contains(where: { $0.kind == .symlink }) else {
                throw DEBPayloadExtractionError.symlinksUnsupported
            }
            let after = try SHA256Digest.fileHex(at: url)
            guard after.digest == expectedHash, after.byteCount == current.byteCount else {
                throw DEBPayloadExtractionError.sourceChanged
            }
            return .init(extractionRoot: destinationRoot, components: expectedEvidence.components,
                         payloadPaths: entries.map(\.path), sourceSHA256: expectedHash, extractedByteCount: total)
        } catch {
            try? FileManager.default.removeItem(at: destinationRoot)
            throw error
        }
    }

    public func deeplyInspect(_ url: URL) async throws -> DEBInspectionEvidence {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard attrs[.type] as? FileAttributeType == .typeRegular,
              let size = (attrs[.size] as? NSNumber)?.uint64Value, size >= 8 else {
            return .init(integrity: .invalid, diagnostics: ["DEB 必须是至少 8 字节的普通文件"])
        }
        guard size <= limits.maxPackageBytes else {
            return .init(integrity: .requiresDeepValidation,
                         diagnostics: ["DEB 超出当前 DEB 深度解析 512 MiB 上限；不将其误判为损坏，保留待包管理器事务前探测。"])
        }
        let bytes = try Data(contentsOf: url, options: [.mappedIfSafe])
        guard UInt64(bytes.count) == size, bytes.prefix(8) == Data("!<arch>\n".utf8) else {
            return .init(integrity: .invalid, diagnostics: ["文件身份/长度异常或 ar magic 无效"])
        }
        let members: [ARMember]
        do { members = try parseAR(bytes) }
        catch { return .init(integrity: .invalid, diagnostics: ["ar 验证失败：\(error.localizedDescription)"]) }
        let hasFormatMarker = members.first?.name == "debian-binary"
            && members.first?.data == Data("2.0\n".utf8)
        if hasFormatMarker {
            do { try validateDEBMemberOrder(members) }
            catch { return .init(integrity: .invalid, diagnostics: ["DEB 核心成员顺序验证失败：\(error.localizedDescription)"]) }
        } else {
            // The only marker-less form admitted to component-only inspection is a
            // single, otherwise-valid data.tar member. It can never become .complete.
            let dataOnly = members.count == 1 && isCoreMember(members[0].name, base: "data.tar")
            guard dataOnly else {
                return .init(integrity: .invalid, diagnostics: ["debian-binary 缺失/错序且不满足单一 data.tar 不完整提取例外"])
            }
        }
        let controlMembers = members.filter { isCoreMember($0.name, base: "control.tar") }
        let dataMembers = members.filter { isCoreMember($0.name, base: "data.tar") }
        guard controlMembers.count <= 1, dataMembers.count <= 1 else {
            return .init(integrity: .invalid, diagnostics: ["检测到多个 control.tar/data.tar 核心成员；拒绝歧义包结构"])
        }
        guard let control = controlMembers.first, let payload = dataMembers.first else {
            // Incomplete packages are never repaired. Payload extraction stage may only receive a positive
            // payload-extraction handoff when the existing data.tar itself has been
            // fully decompressed and structurally validated by DEBIntegrity.
            guard let payload = dataMembers.first else {
                return .init(integrity: .incompleteUsable,
                             hasControlArchive: !controlMembers.isEmpty, hasPayloadArchive: false,
                             diagnostics: ["缺少 data.tar；禁止修复，且没有可准入 Payload extraction stage 的 Payload"])
            }
            do {
                let payloadBytes = try decompress(payload.data, named: payload.name)
                guard UInt64(payloadBytes.count) <= limits.maxExpandedBytes else {
                    return .init(integrity: .invalid, hasPayloadArchive: true,
                                 diagnostics: ["不完整 DEB 的 data.tar 解压后超过 DEB 验证限制"])
                }
                let payloadEntries = try parseTar(payloadBytes)
                let paths = payloadEntries.map(\.path)
                let layoutResult = classifyLayout(architecture: "all", paths: paths)
                let componentResult = await buildComponentEvidence(from: payloadEntries)
                let businessType = classifyBusinessType(paths: paths, components: componentResult.components)
                return .init(integrity: .incompleteUsable, layout: layoutResult.layout,
                             hasControlArchive: false, hasPayloadArchive: true, payloadPaths: paths,
                             diagnostics: ["缺少 control.tar；现有 data.tar 已独立完成压缩流和 Tar 安全验证。禁止修复，仅将 Payload 证据交给 Payload extraction stage。"] + layoutResult.diagnostics + componentResult.diagnostics,
                             provenance: .init(sourceSHA256: SHA256Digest.hex(bytes), sourceByteCount: UInt64(bytes.count),
                                               payloadArchiveSHA256: SHA256Digest.hex(payload.data), payloadMemberName: payload.name),
                             layoutEvidence: layoutResult.evidence,
                             semanticFindings: ["control.tar 缺失；包元数据不完整，不得作为完整 DEB 安装"],
                             businessType: businessType, components: componentResult.components)
            } catch {
                return .init(integrity: .invalid, hasPayloadArchive: true,
                             diagnostics: ["不完整 DEB 的 data.tar 无法安全验证：\(error.localizedDescription)"])
            }
        }
        do {
            let controlMember = control.name, dataMember = payload.name
            let controlBytes = try decompress(control.data, named: controlMember)
            let payloadBytes = try decompress(payload.data, named: dataMember)
            guard UInt64(controlBytes.count) + UInt64(payloadBytes.count) <= limits.maxExpandedBytes else {
                return .init(integrity: .invalid, diagnostics: ["解压后总大小超过 DEB 验证上限"])
            }
            let controlEntries = try parseTar(controlBytes)
            let payloadEntries = try parseTar(payloadBytes)
            guard let control = controlEntries.first(where: { $0.path == "control" && $0.kind == .file }) else {
                return .init(integrity: .invalid, diagnostics: ["control.tar 缺少普通文件 control"])
            }
            let fields = try parseControl(control.content)
            let semantic = try validateControlSemantics(fields)
            let paths = payloadEntries.map(\.path)
            let layoutResult = classifyLayout(architecture: semantic.architecture, paths: paths)
            if layoutResult.layout == .mixed {
                return .init(integrity: .invalid, layout: .mixed, packageIdentifier: semantic.package,
                             version: semantic.version, architecture: semantic.architecture,
                             hasControlArchive: true, hasPayloadArchive: true, payloadPaths: paths,
                             diagnostics: ["Control/Payload 布局证据冲突，拒绝完整包准入"] + layoutResult.diagnostics,
                             provenance: .init(sourceSHA256: SHA256Digest.hex(bytes), sourceByteCount: UInt64(bytes.count),
                                               controlSHA256: SHA256Digest.hex(control.content),
                                               payloadArchiveSHA256: SHA256Digest.hex(payload.data),
                                               controlMemberName: controlMember, payloadMemberName: dataMember),
                             layoutEvidence: layoutResult.evidence, semanticFindings: semantic.findings)
            }
            let scriptNames = ["config", "preinst", "postinst", "prerm", "postrm"].filter { name in
                controlEntries.contains(where: { $0.path == name })
            }
            let scriptFindings = scriptNames.map { "maintainer-script:\($0)" }
            let specialControlFiles = ["conffiles", "triggers"].filter { name in controlEntries.contains(where: { $0.path == name }) }
            let specialControlFindings = specialControlFiles.map { "control-special-file:\($0)" }
            let provenance = DEBInspectionProvenance(sourceSHA256: SHA256Digest.hex(bytes),
                sourceByteCount: UInt64(bytes.count), controlSHA256: SHA256Digest.hex(control.content),
                payloadArchiveSHA256: SHA256Digest.hex(payload.data), controlMemberName: controlMember,
                payloadMemberName: dataMember)
            let componentResult = await buildComponentEvidence(from: payloadEntries)
            let businessType = classifyBusinessType(paths: paths, components: componentResult.components)
            return .init(integrity: .complete, layout: layoutResult.layout, packageIdentifier: semantic.package,
                         version: semantic.version, architecture: semantic.architecture,
                         hasControlArchive: true, hasPayloadArchive: true, payloadPaths: paths,
                         diagnostics: ["ar、压缩流、tar 结构和 Control 单 stanza 语义验证通过。",
                                       "维护脚本仅识别名称（\(scriptNames.joined(separator: ", "))），绝不执行。"] + layoutResult.diagnostics + componentResult.diagnostics,
                         provenance: provenance, layoutEvidence: layoutResult.evidence,
                         semanticFindings: semantic.findings + scriptFindings + specialControlFindings, businessType: businessType, components: componentResult.components)
        } catch DeepError.unsupportedCompression(let name) {
            return .init(integrity: .requiresDeepValidation, hasControlArchive: true, hasPayloadArchive: true,
                         diagnostics: ["压缩格式暂未在当前平台实现安全解码：\(name)。不能据此认定损坏或完整，保持 requiresDeepValidation。"])
        } catch {
            return .init(integrity: .invalid, hasControlArchive: true, hasPayloadArchive: true,
                         diagnostics: ["压缩流/tar/Control 深度验证失败：\(error.localizedDescription)"])
        }
    }

    private func buildComponentEvidence(from entries: [Entry]) async -> (components: [E1PayloadComponentEvidence], diagnostics: [String]) {
        var result: [E1PayloadComponentEvidence] = [], diagnostics: [String] = []
        for entry in entries.prefix(20_000) {
            let path = entry.path
            switch entry.kind {
            case .directory:
                result.append(.init(relativePath: path, kind: .directory))
            case .symlink:
                result.append(.init(relativePath: path, kind: .symlink, diagnostics: ["符号链接只记录，不跟随读取。"]))
            case .file:
                let digest = SHA256Digest.hex(entry.content)
                let lower = path.lowercased()
                let kind: E1PayloadComponentKind
                if BinaryFileMagic.isMachO(entry.content) { kind = lower.hasSuffix(".dylib") ? .dynamicLibrary : .machO }
                else if lower.hasSuffix(".plist") {
                    if lower.hasSuffix("/info.plist") { kind = .informationPlist }
                    else { kind = E1FilterPlistInspector.inspect(entry.content).isValidFilter ? .filterPlist : .resource }
                }
                else if lower.hasSuffix(".app") { kind = .applicationBundle }
                else if lower.hasSuffix(".framework") { kind = .frameworkBinary }
                else if lower.hasPrefix("usr/bin/") || lower.hasPrefix("usr/sbin/") || lower.hasPrefix("bin/") || lower.hasPrefix("sbin/") { kind = .executable }
                else { kind = .resource }
                var report: BinaryEvidenceReport?
                if BinaryFileMagic.isMachO(entry.content), let binaryEvidenceProvider {
                    do {
                        report = try await binaryEvidenceProvider.analyze(.init(inputID: "deb-payload-\(digest)", relativePath: path,
                            data: entry.content, expectedSHA256: digest,
                            requestedCapabilities: [.machOHeader, .universalBinary, .loadCommands, .sections, .dependencies, .symbolTable, .exports, .binds, .linkEdit, .chainedFixups, .objectiveCSections, .objectiveCMetadata]))
                    } catch { diagnostics.append("\(path)：Binary Intelligence Core 分析失败：\(error.localizedDescription)") }
                }
                result.append(.init(relativePath: path, kind: kind, byteCount: UInt64(entry.content.count), sha256: digest, binaryEvidence: report))
            }
        }
        if entries.count > 20_000 { diagnostics.append("Payload 组件记录达到 20,000 项预算上限；其余条目仍参与结构校验但不进入组件清单。") }
        return (result, diagnostics)
    }

    private func classifyBusinessType(paths: [String], components: [E1PayloadComponentEvidence]) -> E1PackageBusinessType {
        let normalized = paths.map { $0.hasPrefix("./") ? String($0.dropFirst(2)) : $0 }
        let pluginLayout = normalized.contains { path in
            let p = path.lowercased()
            return p.contains("mobilesubstrate/dynamiclibraries/") || p.contains("tweakinject/") ||
                p.contains("substrate/dynamiclibraries/") || p.contains("preferencebundles/") || p.contains("preference_loader/")
        }
        let pluginBinary = components.contains { $0.kind == .dynamicLibrary }
        let softwareLayout = normalized.contains { path in
            let p = path.lowercased()
            return p.hasPrefix("applications/") || p.hasPrefix("var/jb/applications/") ||
                p.hasPrefix("usr/bin/") || p.hasPrefix("usr/sbin/") || p.hasPrefix("usr/libexec/") ||
                p.hasPrefix("bin/") || p.hasPrefix("sbin/") || p.contains("launchdaemons/")
        }
        let softwareBinary = components.contains { component in
            let rawPath = component.relativePath.lowercased()
            let path = rawPath.hasPrefix("./") ? String(rawPath.dropFirst(2)) : rawPath
            return component.kind == .executable || component.kind == .applicationBundle ||
                ((path.hasPrefix("applications/") || path.hasPrefix("var/jb/applications/")) && component.kind == .machO) ||
                ((path.hasPrefix("usr/bin/") || path.hasPrefix("usr/sbin/") || path.hasPrefix("usr/libexec/") || path.hasPrefix("bin/") || path.hasPrefix("sbin/")) && component.kind == .machO)
        }
        // Classification uses corroborating payload structure, never the Control Section or filename alone.
        let plugin = pluginLayout && pluginBinary
        let software = softwareLayout && softwareBinary
        if plugin && software { return .mixed }
        if plugin { return .plugin }
        if software { return .software }
        return .unknown
    }



    private enum DeepError: Error, LocalizedError { case ar(String), tar(String), unsupportedCompression(String), decompression(String)
        var errorDescription: String? { switch self { case .ar(let s), .tar(let s), .decompression(let s): return s; case .unsupportedCompression(let s): return s } }
    }
    private struct ARMember: Sendable { let name: String; let data: Data }

    private func isCoreMember(_ name: String, base: String) -> Bool {
        name == base || name.hasPrefix(base + ".")
    }

    /// Debian binary packages use an ordered ar container. Unknown extension members
    /// before data.tar are accepted only when underscore-prefixed; trailing members
    /// after data.tar are structurally checked but never interpreted as payload.
    private func validateDEBMemberOrder(_ members: [ARMember]) throws {
        guard !members.isEmpty, members[0].name == "debian-binary" else {
            throw DeepError.ar("debian-binary 必须是首成员")
        }
        let controls = members.indices.filter { isCoreMember(members[$0].name, base: "control.tar") }
        let payloads = members.indices.filter { isCoreMember(members[$0].name, base: "data.tar") }
        guard controls.count <= 1, payloads.count <= 1 else {
            throw DeepError.ar("control.tar/data.tar 核心成员重复")
        }
        if let control = controls.first, let payload = payloads.first, control >= payload {
            throw DeepError.ar("control.tar 必须位于 data.tar 之前")
        }
        let dataIndex = payloads.first ?? members.count
        for index in 1..<dataIndex {
            let name = members[index].name
            if index != controls.first && !name.hasPrefix("_") {
                throw DeepError.ar("核心成员之间出现非下划线扩展成员：\(name)")
            }
        }
    }

    private func parseAR(_ d: Data) throws -> [ARMember] {
        var p = 8, result: [ARMember] = [], seen = Set<String>()
        while p < d.count {
            guard result.count < 4096, d.count - p >= 60 else { throw DeepError.ar("ar header 截断或成员数量超限") }
            let h = d[p..<(p+60)]
            guard h[h.index(h.startIndex, offsetBy: 58)] == 0x60,
                  h[h.index(h.startIndex, offsetBy: 59)] == 0x0A else { throw DeepError.ar("ar header trailer 错误") }
            func field(_ r: Range<Int>) -> String {
                String(decoding: h[h.index(h.startIndex, offsetBy:r.lowerBound)..<h.index(h.startIndex, offsetBy:r.upperBound)], as: UTF8.self).trimmingCharacters(in: .whitespaces)
            }
            let raw = field(0..<16), timestamp = field(16..<28), uid = field(28..<34)
            let gid = field(34..<40), mode = field(40..<48), sizeText = field(48..<58)
            func decimal(_ value: String) -> Bool { !value.isEmpty && value.utf8.allSatisfy { $0 >= 48 && $0 <= 57 } }
            func octal(_ value: String) -> Bool { !value.isEmpty && value.utf8.allSatisfy { $0 >= 48 && $0 <= 55 } }
            guard decimal(timestamp), decimal(uid), decimal(gid), octal(mode), decimal(sizeText),
                  let n = Int(sizeText), n >= 0,
                  !raw.isEmpty, !raw.hasPrefix("/"), !raw.hasPrefix("#1/"),
                  raw.utf8.allSatisfy({ $0 >= 0x21 && $0 <= 0x7e }) else {
                throw DeepError.ar("ar 名称、时间、uid/gid、mode 或 size 字段非法")
            }
            let name = raw.hasSuffix("/") ? String(raw.dropLast()) : raw
            guard !name.isEmpty, !name.contains("/"), !name.contains("\\"),
                  !name.contains(where: { $0.isWhitespace }), seen.insert(name).inserted else {
                throw DeepError.ar("ar 成员名称不安全或重复：\(name)")
            }
            let start = p + 60
            guard n <= d.count - start else { throw DeepError.ar("ar member 越界") }
            result.append(.init(name: name, data: d.subdata(in: start..<(start+n))))
            let pad = n & 1
            guard n + pad <= d.count - start, pad == 0 || d[start+n] == 0x0A else { throw DeepError.ar("ar padding 无效") }
            p = start + n + pad
        }
        guard p == d.count else { throw DeepError.ar("ar 尾部未解析") }
        return result
    }
    private func decompress(_ input: Data, named name: String) throws -> Data {
        let base = name.hasPrefix("control.tar") ? "control.tar" : "data.tar"
        let suffix = String(name.dropFirst(base.count))
        let format: Int
        if base == "control.tar" && !["", ".gz", ".xz", ".zst"].contains(suffix) {
            throw DeepError.unsupportedCompression(name)
        }
        switch suffix {
        case "": format = 0
        case ".gz": format = 1
        case ".xz": format = 2
        case ".zst": format = 3
        case ".bz2": format = 4
        case ".lzma": format = 5
        default: throw DeepError.unsupportedCompression(name)
        }
        guard !input.isEmpty else { throw DeepError.decompression("\(name) 压缩成员为空") }
        let (ratioCap, overflow) = UInt64(input.count).multipliedReportingOverflow(by: limits.maxCompressionRatio)
        let outputCap = min(limits.maxExpandedBytes, limits.maxSingleMemberBytes,
                            overflow ? limits.maxExpandedBytes : ratioCap)
        let limit = Int(min(outputCap, UInt64(Int32.max)))
        var out: UnsafeMutablePointer<UInt8>?, count = 0
        let rc = input.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return im_deb_decompress(base, raw.count, Int32(format), limit, &out, &count)
        }
        guard rc == 0, let out else {
            if rc == -20 { throw DeepError.decompression("\(name) 超过单成员解压/压缩比限制") }
            throw DeepError.decompression("\(name) 解码失败（\(rc)）")
        }
        defer { im_decompress_free(out) }
        guard UInt64(count) <= outputCap else { throw DeepError.decompression("\(name) 解压结果超过限制") }
        return Data(bytes: out, count: count)
    }
    private struct Entry { enum Kind { case file, directory, symlink } ; let path: String; let kind: Kind; let content: Data; let linkTarget: String? }

    /// Reads ustar plus bounded POSIX pax and modern GNU long-name records.
    /// PAX metadata is interpreted, never materialized as payload files.
    private func parseTar(_ d: Data) throws -> [Entry] {
        guard !d.isEmpty, d.count % 512 == 0 else { throw DeepError.tar("tar 长度不是 512-byte block 的整数倍") }
        var offset = 0, entries: [Entry] = [], seen = Set<String>()
        var entryKinds: [String: Entry.Kind] = [:]
        var sawEndMarker = false
        var pendingLongName: String?, pendingLongLink: String?
        var localPAX: [String:String] = [:], globalPAX: [String:String] = [:]
        var hasPendingLocalPAX = false
        let maxExtendedHeaderBytes = 1024 * 1024
        let maxPAXAttributes = 4096

        func fieldText(_ h: Data, _ range: Range<Int>) -> String {
            let bytes = h[range]
            let body = bytes.prefix { $0 != 0 }
            return String(decoding: body, as: UTF8.self).trimmingCharacters(in: .whitespaces)
        }
        func number(_ h: Data, _ range: Range<Int>, _ label: String) throws -> Int64 {
            let bytes = Array(h[range])
            guard !bytes.isEmpty else { throw DeepError.tar("tar \(label) 字段为空") }
            // GNU/base-256: high bit marks binary; remaining bits are signed two's-complement.
            if bytes[0] & 0x80 != 0 {
                // GNU base-256 is signed; package sizes/IDs/timestamps used by this
                // validator must be non-negative. Permit wide fields with zero extension.
                guard bytes[0] & 0x40 == 0 else { throw DeepError.tar("tar \(label) base-256 负值不允许") }
                var value: Int64 = Int64(bytes[0] & 0x3f)
                for byte in bytes.dropFirst() {
                    let (shifted, overflow1) = value.multipliedReportingOverflow(by: 256)
                    let (added, overflow2) = shifted.addingReportingOverflow(Int64(byte))
                    guard !overflow1, !overflow2 else { throw DeepError.tar("tar \(label) base-256 数值溢出") }
                    value = added
                }
                return value
            }
            let raw = String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: CharacterSet(charactersIn: " \0"))
            if raw.isEmpty { return 0 }
            guard raw.utf8.allSatisfy({ $0 >= 48 && $0 <= 55 }), let value = Int64(raw, radix: 8), value >= 0 else {
                throw DeepError.tar("tar \(label) 八进制字段非法")
            }
            return value
        }
        func parsePAX(_ data: Data) throws -> [String:String] {
            guard !data.isEmpty, data.count <= maxExtendedHeaderBytes,
                  let text = String(data: data, encoding: .utf8) else { throw DeepError.tar("PAX 扩展头为空、超限或不是 UTF-8") }
            let bytes = Array(text.utf8)
            var cursor = 0, values: [String:String] = [:]
            while cursor < bytes.count {
                let space = bytes[cursor...].firstIndex(of: 0x20)
                guard let space, space > cursor else { throw DeepError.tar("PAX 记录缺少长度分隔符") }
                let lengthText = String(decoding: bytes[cursor..<space], as: UTF8.self)
                guard lengthText.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                      let length = Int(lengthText), length > (space - cursor + 3),
                      length <= bytes.count - cursor else { throw DeepError.tar("PAX 记录长度非法或越界") }
                let end = cursor + length
                guard bytes[end - 1] == 0x0A,
                      let equal = bytes[(space + 1)..<(end - 1)].firstIndex(of: 0x3D), equal > space + 1 else {
                    throw DeepError.tar("PAX key/value 记录格式非法")
                }
                let key = String(decoding: bytes[(space + 1)..<equal], as: UTF8.self)
                let value = String(decoding: bytes[(equal + 1)..<(end - 1)], as: UTF8.self)
                guard !key.isEmpty, key.utf8.allSatisfy({ $0 >= 0x21 && $0 <= 0x7e }) else {
                    throw DeepError.tar("PAX key 非法：\(key)")
                }
                // POSIX pax resolves repeated attributes deterministically: the last
                // occurrence in the effective extended-header sequence wins.
                values[key] = value
                guard values.count <= maxPAXAttributes else { throw DeepError.tar("PAX 属性数量超过限制") }
                cursor = end
            }
            return values
        }

        while offset + 512 <= d.count {
            let h = d.subdata(in: offset..<(offset + 512))
            if h.allSatisfy({ $0 == 0 }) {
                guard d.count - offset >= 1024, d[offset...].allSatisfy({ $0 == 0 }) else { throw DeepError.tar("tar 结束标记缺少双零块或尾部含非零数据") }
                sawEndMarker = true
                break
            }
            let expected = try number(h, 148..<156, "checksum")
            var sum: UInt64 = 0
            for i in 0..<512 { sum += (148..<156).contains(i) ? 32 : UInt64(h[i]) }
            guard UInt64(expected) == sum else { throw DeepError.tar("tar checksum 不匹配") }
            let size64 = try number(h, 124..<136, "size")
            guard size64 <= limits.maxExpandedBytes, size64 <= UInt64(Int.max), entries.count < limits.maxEntries else {
                throw DeepError.tar("tar entry size 或数量限制失败")
            }
            var size = Int(size64)
            let start = offset + 512
            guard size <= d.count - start else { throw DeepError.tar("tar 扩展/文件内容截断") }
            var blocks = size / 512 + (size % 512 == 0 ? 0 : 1)
            guard blocks <= (d.count - start) / 512 else { throw DeepError.tar("tar block 越界") }
            let type = h[156]
            var body = d.subdata(in: start..<(start + size))
            if size % 512 != 0 {
                let paddingStart = start + size, paddingEnd = start + blocks * 512
                guard d[paddingStart..<paddingEnd].allSatisfy({ $0 == 0 }) else { throw DeepError.tar("tar 内容 padding 含非零数据") }
            }
            var next = start + blocks * 512

            if type == 120 || type == 103 { // POSIX pax local/global extended header.
                let attrs = try parsePAX(body)
                if type == 120 {
                    hasPendingLocalPAX = true
                    for (key, value) in attrs { localPAX[key] = value }
                    guard localPAX.count <= maxPAXAttributes else { throw DeepError.tar("PAX local 属性数量超过限制") }
                } else {
                    for (key, value) in attrs { if value.isEmpty { globalPAX.removeValue(forKey: key) } else { globalPAX[key] = value } }
                    guard globalPAX.count <= maxPAXAttributes else { throw DeepError.tar("PAX global 属性数量超过限制") }
                }
                offset = next
                continue
            }
            if type == 76 || type == 75 { // GNU LongLink / LongName.
                guard size > 0, size <= maxExtendedHeaderBytes else { throw DeepError.tar("GNU LongLink 长度无效") }
                let raw = body
                guard let zero = raw.firstIndex(of: 0), raw[(zero + 1)...].allSatisfy({ $0 == 0 }),
                      let value = String(data: raw[..<zero], encoding: .utf8), !value.isEmpty else {
                    throw DeepError.tar("GNU LongLink 内容无效")
                }
                if type == 76 { guard pendingLongName == nil else { throw DeepError.tar("重复 GNU LongName") }; pendingLongName = value }
                else { guard pendingLongLink == nil else { throw DeepError.tar("重复 GNU LongLink target") }; pendingLongLink = value }
                offset = next
                continue
            }

            var pax = globalPAX
            for (key, value) in localPAX {
                if value.isEmpty { pax.removeValue(forKey: key) }
                else { pax[key] = value }
            }
            if let paxSize = pax["size"] {
                guard !paxSize.isEmpty, paxSize.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                      let parsed = UInt64(paxSize), parsed <= limits.maxExpandedBytes,
                      parsed <= UInt64(Int.max) else { throw DeepError.tar("PAX size 属性非法或超限") }
                size = Int(parsed)
                guard size <= d.count - start else { throw DeepError.tar("PAX size 指定的数据被截断") }
                blocks = size / 512 + (size % 512 == 0 ? 0 : 1)
                guard blocks <= (d.count - start) / 512 else { throw DeepError.tar("PAX size 对应的 tar block 越界") }
                body = d.subdata(in: start..<(start + size))
                next = start + blocks * 512
            }
            let rawHeaderPath = {
                let name = fieldText(h, 0..<100), prefix = fieldText(h, 345..<500)
                return prefix.isEmpty ? name : prefix + "/" + name
            }()
            let rawPath = pax["path"] ?? pendingLongName ?? rawHeaderPath
            let rawLink = pax["linkpath"] ?? pendingLongLink ?? fieldText(h, 157..<257)
            pendingLongName = nil; pendingLongLink = nil; localPAX.removeAll(); hasPendingLocalPAX = false

            // GNU sparse metadata is deliberately rejected: interpreting it as an ordinary
            // file would produce an incomplete or misleading payload inventory.
            if pax.keys.contains(where: { $0.hasPrefix("GNU.sparse") }) {
                throw DeepError.tar("GNU sparse 扩展暂不支持，拒绝将稀疏文件误判为普通文件")
            }
            if let charset = pax["hdrcharset"] {
                guard charset == "BINARY" || charset == "ISO-IR 10646 2000 UTF-8" else { throw DeepError.tar("PAX hdrcharset 不受支持") }
                if charset == "BINARY" {
                    let pathIsNonASCII = (pax["path"] ?? "").utf8.contains(where: { $0 >= 0x80 })
                    let linkIsNonASCII = (pax["linkpath"] ?? "").utf8.contains(where: { $0 >= 0x80 })
                    guard !pathIsNonASCII, !linkIsNonASCII else { throw DeepError.tar("PAX hdrcharset=BINARY 的非 ASCII 路径不支持跨平台解释") }
                }
            }
            guard !rawPath.hasPrefix("/"), !rawPath.contains("\0") else {
                throw DeepError.tar("tar 路径为绝对路径或包含 NUL")
            }
            let normalized = rawPath.hasPrefix("./") ? String(rawPath.dropFirst(2)) : rawPath
            let path = normalized.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if (path.isEmpty || path == ".") && (type == 53 || type == 0 || type == 48) {
                guard size == 0 else { throw DeepError.tar("tar 根目录条目携带数据") }
                offset = next
                continue
            }
            let pathComponents = path.split(separator: "/", omittingEmptySubsequences: false)
            guard !path.isEmpty, !path.hasPrefix("/"), !path.contains("\\"),
                  !path.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
                  !pathComponents.contains(where: { $0.isEmpty || $0 == ".." || $0 == "." }),
                  seen.insert(path).inserted else { throw DeepError.tar("tar 路径不安全、含空组件或重复：\(rawPath)") }
            let kind: Entry.Kind
            switch type { case 0, 48: kind = .file; case 53: kind = .directory; case 50: kind = .symlink
            default: throw DeepError.tar("拒绝硬链接、设备节点、稀疏文件或未知 tar 类型") }
            let components = path.split(separator: "/").map(String.init)
            if components.count > 1 {
                for length in 1..<components.count {
                    let ancestor = components.prefix(length).joined(separator: "/")
                    if let ancestorKind = entryKinds[ancestor], ancestorKind != .directory {
                        throw DeepError.tar("条目路径穿过先前的非目录节点：\(ancestor)")
                    }
                }
            }
            if kind != .directory && entryKinds.keys.contains(where: { $0.hasPrefix(path + "/") }) {
                throw DeepError.tar("非目录条目覆盖已有子路径：\(path)")
            }
            if kind == .symlink {
                guard !rawLink.isEmpty, !rawLink.hasPrefix("/"), !rawLink.contains("\\"), !rawLink.contains("\0") else { throw DeepError.tar("符号链接目标为空、绝对路径或包含非法字符") }
                var stack = Array(path.split(separator: "/").dropLast().map(String.init))
                for part in rawLink.split(separator: "/") {
                    if part == ".." { guard !stack.isEmpty else { throw DeepError.tar("符号链接目标越出归档根目录") }; stack.removeLast() }
                    else if part != "." { stack.append(String(part)) }
                }
            }
            guard kind == .file || size == 0 else { throw DeepError.tar("非普通文件条目包含数据") }
            entries.append(.init(path: path, kind: kind, content: kind == .file ? body : Data(), linkTarget: kind == .symlink ? rawLink : nil))
            entryKinds[path] = kind
            offset = next
        }
        guard sawEndMarker else { throw DeepError.tar("tar 缺少完整双零块结束标记") }
        guard pendingLongName == nil, pendingLongLink == nil, !hasPendingLocalPAX else { throw DeepError.tar("tar 结束时存在未匹配的 GNU/PAX 扩展头") }
        guard !entries.isEmpty else { throw DeepError.tar("tar 归档为空") }
        try validateSymlinkGraph(entries)
        return entries
    }

    /// Reject symlink cycles and targets that resolve through a cyclic symlink prefix.
    /// Links remain metadata only in DEBIntegrity; this prevents unsafe topology from reaching Payload extraction stage.
    private func validateSymlinkGraph(_ entries: [Entry]) throws {
        let links = Dictionary(uniqueKeysWithValues: try entries.compactMap { entry -> (String, String)? in
            guard entry.kind == .symlink, let target = entry.linkTarget else { return nil }
            var stack = Array(entry.path.split(separator: "/").dropLast().map(String.init))
            for component in target.split(separator: "/") {
                if component == ".." {
                    guard !stack.isEmpty else { throw DeepError.tar("符号链接目标越出归档根目录") }
                    stack.removeLast()
                } else if component != "." { stack.append(String(component)) }
            }
            return (entry.path, stack.joined(separator: "/"))
        })
        var edges: [String: String] = [:]
        for (link, target) in links {
            let parts = target.split(separator: "/").map(String.init)
            for length in stride(from: parts.count, through: 1, by: -1) {
                let prefix = parts.prefix(length).joined(separator: "/")
                if links[prefix] != nil { edges[link] = prefix; break }
            }
        }
        var visiting = Set<String>(), visited = Set<String>()
        func visit(_ node: String) throws {
            if visited.contains(node) { return }
            guard visiting.insert(node).inserted else { throw DeepError.tar("检测到符号链接循环：\(node)") }
            if let next = edges[node] { try visit(next) }
            visiting.remove(node); visited.insert(node)
        }
        for node in links.keys { try visit(node) }
    }
    private func parseControl(_ data: Data) throws -> [String:String] {
        guard let text = String(data: data, encoding: .utf8), !text.isEmpty,
              !text.unicodeScalars.contains(where: { $0.value == 0 }),
              !text.hasPrefix("\u{FEFF}") else { throw DeepError.tar("Control 必须是非空、无 BOM/NUL 的 UTF-8") }
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
        guard !normalized.contains("\r") else { throw DeepError.tar("Control 含有孤立 CR 换行") }
        var fields: [String:String] = [:], current: String?, stanzaCount = 1
        for (index, line) in normalized.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            let value = String(line)
            if value.isEmpty {
                if index != normalized.split(separator: "\n", omittingEmptySubsequences: false).count - 1 { stanzaCount += 1 }
                current = nil; continue
            }
            if value.first == " " || value.first == "\t" {
                guard let key = current else { throw DeepError.tar("Control 第 \(index + 1) 行存在无归属 continuation") }
                fields[key, default: ""] += "\n" + value.dropFirst().description
                continue
            }
            guard let colon = value.firstIndex(of: ":") else { throw DeepError.tar("Control 第 \(index + 1) 行缺少冒号") }
            let rawKey = String(value[..<colon])
            guard rawKey.range(of: "^[A-Za-z0-9][A-Za-z0-9-]*$", options: .regularExpression) != nil else {
                throw DeepError.tar("Control 字段名非法：\(rawKey)")
            }
            let key = rawKey.lowercased()
            guard fields[key] == nil else { throw DeepError.tar("Control 字段重复或大小写冲突：\(rawKey)") }
            let rawValue = String(value[value.index(after: colon)...])
            fields[key] = rawValue.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
            current = key
        }
        guard stanzaCount == 1 else { throw DeepError.tar("二进制包 DEBIAN/control 必须只有一个 stanza") }
        return fields
    }

    private func validateControlSemantics(_ fields: [String:String]) throws -> (package: String, version: String, architecture: String, findings: [String]) {
        guard let package = fields["package"], package.range(of: "^[a-z0-9][a-z0-9+.-]+$", options: .regularExpression) != nil,
              package.utf8.count <= 255 else { throw DeepError.tar("Package 缺失或不符合 Debian 包名语法") }
        guard let version = fields["version"], isValidDebianVersion(version) else {
            throw DeepError.tar("Version 缺失或不符合 Debian version 字段基本语法")
        }
        guard let architecture = fields["architecture"], architecture != "any",
              architecture.range(of: "^(all|[a-z0-9][a-z0-9-]*)$", options: .regularExpression) != nil else {
            throw DeepError.tar("Architecture 缺失或非法；二进制包不接受 any/wildcard 列表")
        }
        guard let maintainer = fields["maintainer"], !maintainer.trimmingCharacters(in: .whitespaces).isEmpty,
              let description = fields["description"], !description.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw DeepError.tar("二进制 Control 缺少 Maintainer 或 Description")
        }
        var findings = ["Package 名称语法通过", "Version 字段语法通过", "Architecture 为单一二进制架构标识", "Maintainer/Description 存在"]
        if architecture == "all" { findings.append("Architecture=all：架构无关声明；仍需检查 Payload 中 Mach-O 是否与声明矛盾") }
        if let source = fields["source"], source.isEmpty { throw DeepError.tar("Source 字段存在但为空") }
        for key in ["pre-depends", "depends", "conflicts", "breaks", "replaces"] {
            if let value = fields[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                findings.append("control-relationship:\(key):\(value)")
            }
        }
        return (package, version, architecture, findings)
    }

    private func isValidDebianVersion(_ value: String) -> Bool {
        guard !value.isEmpty, value.range(of: "^[0-9][A-Za-z0-9.+:~-]*$", options: .regularExpression) != nil,
              !value.contains(" "), !value.contains("\t"), value.filter({ $0 == ":" }).count <= 1 else { return false }
        let epochAndRest = value.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
        if epochAndRest.count == 2 && (epochAndRest[0].isEmpty || !epochAndRest[0].allSatisfy(\.isNumber)) { return false }
        let rest = String(epochAndRest.last ?? "")
        let versionParts = rest.split(separator: "-", omittingEmptySubsequences: false)
        return !rest.isEmpty && versionParts.allSatisfy { !$0.isEmpty }
    }

    private func classifyLayout(architecture: String, paths: [String]) -> (layout: DEBPackageLayout, evidence: [DEBLayoutEvidence], diagnostics: [String]) {
        let arch = architecture.lowercased()
        let hasVarJB = paths.contains { $0 == "var/jb" || $0.hasPrefix("var/jb/") }
        let hasRootlessPrefixedPayload = paths.contains { $0.hasPrefix("var/jb/Library/") || $0.hasPrefix("var/jb/usr/") }
        let rootfulRoots = ["Library/", "usr/", "Applications/", "System/", "bin/", "sbin/", "etc/"]
        let hasUnprefixedRootfulPayload = paths.contains { path in rootfulRoots.contains(where: { path.hasPrefix($0) }) }
        var evidence: [DEBLayoutEvidence] = [], diagnostics: [String] = []
        if arch == "iphoneos-arm64" { evidence.append(.init(identifier: "architecture.rootless", observedValue: arch, source: "DEBIAN/control:Architecture", strength: .decisive)) }
        if arch == "iphoneos-arm64e" { evidence.append(.init(identifier: "architecture.roothide", observedValue: arch, source: "DEBIAN/control:Architecture", strength: .decisive)) }
        if arch == "iphoneos-arm" { evidence.append(.init(identifier: "architecture.rootful", observedValue: arch, source: "DEBIAN/control:Architecture", strength: .decisive)) }
        if hasVarJB { evidence.append(.init(identifier: "payload.var-jb", observedValue: "var/jb", source: "data.tar paths", strength: .decisive)) }
        if hasUnprefixedRootfulPayload { evidence.append(.init(identifier: "payload.unprefixed-root", observedValue: "root-level system paths", source: "data.tar paths", strength: .corroborating)) }
        let archRootless = arch == "iphoneos-arm64", archHide = arch == "iphoneos-arm64e", archRootful = arch == "iphoneos-arm"
        let pathRootless = hasVarJB, pathRootful = hasUnprefixedRootfulPayload && !hasRootlessPrefixedPayload
        if (archRootless && pathRootful) || (archHide && pathRootless) || (archRootful && pathRootless) || (pathRootless && pathRootful) {
            diagnostics.append("Architecture 与 Payload 安装前缀互相矛盾，布局标记 Mixed")
            evidence.append(.init(identifier: "layout.conflict", observedValue: "architecture/payload mismatch", source: "Control + data.tar cross-check", strength: .conflicting))
            return (.mixed, evidence, diagnostics)
        }
        if archHide { diagnostics.append("RootHide 由包 Architecture 标识判定；未将 CPU arm64e subtype 等同于包布局") ; return (.rootHide, evidence, diagnostics) }
        if archRootless || pathRootless { diagnostics.append("Rootless 由 iphoneos-arm64 或 var/jb Payload 证据判定"); return (.rootless, evidence, diagnostics) }
        if archRootful || pathRootful { diagnostics.append("Rootful 证据已识别，但当前 InjectManager 安装策略不支持该布局"); return (.rootful, evidence, diagnostics) }
        evidence.append(.init(identifier: "layout.unknown", observedValue: architecture, source: "Control + data.tar", strength: .insufficient))
        diagnostics.append("缺少足以确定 Rootless/RootHide/Rootful 的证据，保持 Unknown")
        return (.unknown, evidence, diagnostics)
    }

}
