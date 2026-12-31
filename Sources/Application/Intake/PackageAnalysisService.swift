import Foundation

/// E1 semantic analysis runs only against immutable staged inputs. It produces evidence and
/// never selects DPKG/Managed routes, executes maintainer scripts, or writes system paths.
public struct E1PackageAnalysisService: Sendable {
    private let binaryEvidenceProvider: any BinaryEvidenceProviding
    private let dyldCacheGateway: (any BinaryIntelligenceGateway)?
    private let debInspector: DEBIntegrityInspectionService
    private let zipStager: DefaultComponentSafeStager
    private let jobs: InstallJobOrchestrator?
    private let publisher: BusinessDataRepositoryPublisherAdapter?
    public init(binaryEvidenceProvider: any BinaryEvidenceProviding,
                dyldCacheGateway: (any BinaryIntelligenceGateway)?,
                jobs: InstallJobOrchestrator? = nil,
                publisher: BusinessDataRepositoryPublisherAdapter? = nil) {
        self.binaryEvidenceProvider = binaryEvidenceProvider
        self.dyldCacheGateway = dyldCacheGateway
        self.jobs = jobs
        self.publisher = publisher
        self.debInspector = DEBIntegrityInspectionService(binaryEvidenceProvider: binaryEvidenceProvider)
        self.zipStager = DefaultComponentSafeStager(limits: .init(maximumSourceBytes: 512 * 1024 * 1024,
            maximumExpandedBytes: 512 * 1024 * 1024, maximumSingleFileBytes: 256 * 1024 * 1024,
            maximumEntries: 20_000, maximumCompressionRatio: 200))
    }

    public func analyze(_ intake: E1InputIntakeResult, depth: E1AnalysisDepth = .full) async throws -> E1PackageAnalysisResult {
        try E1InputEvidenceVerifier.verify(intake)
        var analyzed: [E1AnalyzedInput] = []
        for file in intake.manifest.files {
            let url = intake.stagedDirectory.appendingPathComponent(file.relativePath)
            switch file.kind {
            case .deb, .unverifiedDEB:
                let evidence = await debInspector.inspect(url)
                analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind, debEvidence: evidence,
                    businessType: evidence.businessType, components: evidence.components, diagnostics: evidence.diagnostics))
            case .dylib, .machO:
                do {
                    let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
                    guard values.isRegularFile == true, values.isSymbolicLink != true,
                          let size = values.fileSize, size > 0, size <= 256 * 1024 * 1024 else {
                        throw E1InputIntakeError.invalid(file.relativePath)
                    }
                    let data = try Data(contentsOf: url, options: [.mappedIfSafe])
                    let digest = SHA256Digest.hex(data)
                    if depth == .installationPreflight {
                        let identityReport = try? await binaryEvidenceProvider.analyze(.init(inputID: "e1-identity-\(digest)", relativePath: file.relativePath,
                            data: data, expectedSHA256: digest, requestedCapabilities: [.machOHeader, .universalBinary, .loadCommands]))
                        let component = E1PayloadComponentEvidence(relativePath: file.relativePath,
                            kind: file.kind == .dylib ? .dynamicLibrary : .machO,
                            byteCount: UInt64(data.count), sha256: digest, binaryEvidence: identityReport,
                            diagnostics: [identityReport == nil
                                ? "绿色通道身份预检已执行 Magic/SHA256；轻量 Mach-O Load Command 身份证据不可用。"
                                : "绿色通道仅提取 Mach-O Header/UUID/LC_ID_DYLIB 版本与架构身份；未执行 Objective-C/符号/依赖深度分析。"])
                        analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                            componentRootRelativePath: "", standaloneBinaryEvidence: identityReport, components: [component]))
                    } else {
                        let report = try await binaryEvidenceProvider.analyze(.init(inputID: "e1-standalone-\(digest)", relativePath: file.relativePath,
                            data: data, expectedSHA256: digest,
                            requestedCapabilities: [.machOHeader, .universalBinary, .loadCommands, .sections, .dependencies, .symbolTable, .exports, .binds, .linkEdit, .chainedFixups, .objectiveCSections, .objectiveCMetadata]))
                        let component = E1PayloadComponentEvidence(relativePath: file.relativePath, kind: file.kind == .dylib ? .dynamicLibrary : .machO,
                            byteCount: UInt64(data.count), sha256: digest, binaryEvidence: report)
                        analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                            componentRootRelativePath: "", standaloneBinaryEvidence: report, components: [component]))
                    }
                } catch {
                    analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                        componentRootRelativePath: "", diagnostics: ["独立 Mach-O 分析或预检失败：\(error.localizedDescription)"]))
                }
            case .zip:
                let destination = intake.stagedDirectory.appendingPathComponent(".e1-zip-\(UUID().uuidString)", isDirectory: true)
                do {
                    let staged = try zipStager.stage(inputs: [url], to: destination)
                    let components = try await analyzeStagedComponents(staged, analyzeMachO: depth == .full, identityOnly: depth == .installationPreflight)
                    let business = classifyBusinessType(components: components)
                    analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind, componentRootRelativePath: String(destination.path.dropFirst(intake.stagedDirectory.path.count + 1)),
                        businessType: business, components: components,
                        diagnostics: staged.diagnostics + ["ZIP Central Directory、Local Header、CRC-32 和路径安全校验通过；符号链接/特殊文件拒绝。"]))
                } catch {
                    try? FileManager.default.removeItem(at: destination)
                    analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                        diagnostics: ["ZIP 结构或安全提取验证失败：\(error.localizedDescription)"]))
                }
            case .dyldSharedCache:
                do {
                    let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
                    guard values.isRegularFile == true, values.isSymbolicLink != true,
                          let size = values.fileSize, size >= 104, size <= 2 * 1024 * 1024 * 1024 else {
                        throw E1InputIntakeError.invalid(file.relativePath)
                    }
                    let data = try Data(contentsOf: url, options: [.mappedIfSafe])
                    guard let dyldCacheGateway else { throw BinaryIntelligenceError.unavailableCapability(.dyldSharedCache) }
                    let report = try await dyldCacheGateway.analyzeSharedCache(
                        .init(inputID: "e1-cache-\(file.sha256)", data: data), for: .e1InputProcessing, mode: .readThrough)
                    let component = E1PayloadComponentEvidence(relativePath: file.relativePath, kind: .resource,
                        byteCount: UInt64(data.count), sha256: file.sha256,
                        diagnostics: ["dyld Shared Cache Header 已解析；当前只完成主文件 Header/Mapping 表。"])
                    analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                        sharedCacheEvidence: report, components: [component], diagnostics: report.diagnostics))
                } catch {
                    analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                        diagnostics: ["dyld Shared Cache 解析失败或能力不可用：\\(error.localizedDescription)"]))
                }
            case .applicationBundle, .frameworkBundle, .bundleDirectory, .directory:
                do {
                    let components = try await analyzeDirectoryComponents(url, analyzeMachO: depth == .full, identityOnly: depth == .installationPreflight)
                    analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind, componentRootRelativePath: file.relativePath,
                        businessType: classifyBusinessType(components: components), components: components,
                        diagnostics: ["目录/Bundle 已安全暂存并完成通用组件发现；此步骤不替代 E3/E4 深度业务分析。"]))
                } catch {
                    analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                        diagnostics: ["目录组件发现失败：\\(error.localizedDescription)"]))
                }
            case .genericArchive:
                analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                    diagnostics: ["识别为归档格式，但当前仅实现 ZIP 安全解包；其他归档格式保留输入，等待专用安全 Adapter。"]))
            case .unknown:
                analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                    diagnostics: ["未知文件已安全暂存，等待人工识别；不会自动认定为插件、软件或可安装内容。"]))
            case .propertyList:
                let data = try? Data(contentsOf: url)
                let digest = data.map(SHA256Digest.hex)
                let component = E1PayloadComponentEvidence(relativePath: file.relativePath, kind: .resource,
                    byteCount: UInt64(data?.count ?? 0), sha256: digest,
                    diagnostics: ["识别为普通 Property List，不含可识别 Filter 匹配字段；不得作为插件 Filter Plist 配对或 Green Path 依据。"])
                analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind,
                    componentRootRelativePath: "", components: [component], diagnostics: component.diagnostics))
            case .filterPlist:
                let data = try? Data(contentsOf: url)
                let filter = data.map(E1FilterPlistInspector.inspect) ?? (isValidFilter: false, targetIdentifiers: [], diagnostics: ["Plist 文件不可读取。"])
                let digest = data.map(SHA256Digest.hex)
                let component = E1PayloadComponentEvidence(relativePath: file.relativePath, kind: filter.isValidFilter ? .filterPlist : .resource,
                    byteCount: UInt64(data?.count ?? 0), sha256: digest,
                    diagnostics: filter.isValidFilter ? [] : filter.diagnostics)
                analyzed.append(.init(stagedRelativePath: file.relativePath, kind: file.kind, componentRootRelativePath: "", components: [component],
                    diagnostics: component.diagnostics))
            }
        }
        let allComponents = analyzed.flatMap(\.components)
        let pluginGroups = buildPluginGroups(inputs: analyzed, stagingRoot: intake.stagedDirectory)
        let batchComposition = classifyBatchComposition(intake.manifest.files.map(\.kind))
        let batchBusinessType = classifyBatchBusinessType(inputs: analyzed, pluginGroups: pluginGroups)
        let classificationConfidence: E1ClassificationConfidence = {
            if batchBusinessType == .mixed { return .conflicting }
            if batchBusinessType == .unknown { return .insufficient }
            if analyzed.contains(where: { $0.debEvidence?.integrity == .requiresDeepValidation || $0.debEvidence?.integrity == .invalid }) { return .insufficient }
            if batchBusinessType == .plugin {
                let dylibs = allComponents.filter { $0.kind == .dynamicLibrary }
                if dylibs.isEmpty || dylibs.contains(where: { $0.binaryEvidence == nil || ($0.binaryEvidence?.slices.isEmpty ?? true) }) {
                    return .insufficient
                }
            }
            if pluginGroups.contains(where: { $0.diagnostics.contains(where: { $0.contains("唯一候选配对") }) }) { return .corroborating }
            // A DEB can still be reliably classified as a Plugin when its Filter Plist is absent;
            // that absence affects E6 Green Path admission, not E1 package business identity.
            if batchComposition != .singleDEB && batchBusinessType == .plugin && pluginGroups.contains(where: { $0.pairingStatus != .paired }) {
                return .insufficient
            }
            return .decisive
        }()
        let result = E1PackageAnalysisResult(batchIdentifier: intake.manifest.batchIdentifier,
            installJobIdentifier: intake.manifest.installJobIdentifier,
            inputManifestDigest: intake.manifest.evidenceDigest, inputs: analyzed,
            businessType: batchBusinessType, components: allComponents,
            diagnostics: ["E1 只输出输入完整性、批次组成、组件配对及业务分类证据；DPKG/Managed 路由由后续 Application 编排与策略层决定。",
                "Dylib/Filter Plist 按目录与文件基名配对；单一扩展名、单一 Dylib 或无效 Plist 不单独确立 Plugin 身份。"],
            batchComposition: batchComposition, pluginGroups: pluginGroups,
            classificationConfidence: classificationConfidence)
        // Recheck after analysis as well: an input changed while a parser was consuming it
        // invalidates the whole batch instead of leaving mixed-time evidence behind.
        do {
            try E1InputEvidenceVerifier.verify(intake)
        } catch {
            if let children = try? FileManager.default.contentsOfDirectory(at: intake.stagedDirectory,
                includingPropertiesForKeys: [.isDirectoryKey], options: []) {
                for child in children where child.lastPathComponent.hasPrefix(".e1-zip-") {
                    try? FileManager.default.removeItem(at: child)
                }
            }
            throw error
        }
        let encoder = PropertyListEncoder(); encoder.outputFormat = .binary
        let analysisURL = intake.stagedDirectory.appendingPathComponent("e1-analysis.plist")
        try encoder.encode(result).write(to: analysisURL, options: .atomic)
        // The staged analysis file is E1's durable authority. Publish its complete business
        // result only after the file is atomically committed and the input manifest was reverified.
        if let publisher {
            let revision = UInt64(max(1, Date().timeIntervalSince1970 * 1_000))
            try await publisher.publish(kind: .inputAnalysis, entityID: intake.manifest.batchIdentifier,
                revision: revision, value: result,
                sourceRecordIDs: [intake.manifest.batchIdentifier, intake.manifest.installJobIdentifier],
                correlationID: intake.manifest.batchIdentifier, updatedAt: Date())
        }
        if let jobs {
            let jobID = InstallJobID(intake.manifest.installJobIdentifier)
            if let current = try await jobs.find(jobID), current.state == .inputIdentified {
                _ = try await jobs.apply(.packageClassified, to: jobID)
            }
        }
        return result
    }

    private func analyzeDirectoryComponents(_ root: URL, analyzeMachO: Bool, identityOnly: Bool = false) async throws -> [E1PayloadComponentEvidence] {
        guard let enumerator = FileManager.default.enumerator(at: root,
            includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey],
            options: []) else { throw E1InputIntakeError.invalid(root.lastPathComponent) }
        var components: [E1PayloadComponentEvidence] = []
        while let url = enumerator.nextObject() as? URL {
            guard components.count < 20_000 else { throw E1InputIntakeError.tooManyEntries }
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey])
            let relative = String(url.path.dropFirst(root.path.count)).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            guard values.isSymbolicLink != true else { throw E1InputIntakeError.unsafeDirectory(url.path) }
            if values.isDirectory == true {
                components.append(.init(relativePath: relative, kind: .directory))
                continue
            }
            guard values.isRegularFile == true else { throw E1InputIntakeError.invalid(relative) }
            let size = UInt64(max(0, values.fileSize ?? 0))
            guard size <= 256 * 1024 * 1024 else {
                components.append(.init(relativePath: relative, kind: .resource, byteCount: size,
                    diagnostics: ["文件超过 E1 内存分析上限，保留为资源，不载入 Binary Intelligence Core。"]))
                continue
            }
            let data = try Data(contentsOf: url, options: [.mappedIfSafe])
            let digest = SHA256Digest.hex(data)
            let lower = relative.lowercased()
            if BinaryFileMagic.isMachO(data) {
                let kind: E1PayloadComponentKind = lower.hasSuffix(".dylib") ? .dynamicLibrary : .machO
                if !analyzeMachO && !identityOnly {
                    components.append(.init(relativePath: relative, kind: kind, byteCount: size, sha256: digest,
                        diagnostics: ["安装预检模式：仅识别 Mach-O Magic 和 SHA256；未解析 Objective-C。"]))
                    continue
                }
                do {
                    let capabilities: Set<BinaryAnalysisCapability> = identityOnly && !analyzeMachO
                        ? [.machOHeader, .universalBinary, .loadCommands]
                        : [.machOHeader, .universalBinary, .loadCommands, .sections, .dependencies, .symbolTable, .exports, .binds, .linkEdit, .chainedFixups, .objectiveCSections, .objectiveCMetadata]
                    let report = try await binaryEvidenceProvider.analyze(.init(inputID: "e1-directory-\(digest)", relativePath: relative,
                        data: data, expectedSHA256: digest, requestedCapabilities: capabilities))
                    components.append(.init(relativePath: relative, kind: kind, byteCount: size, sha256: digest,
                        binaryEvidence: report, diagnostics: identityOnly && !analyzeMachO
                            ? ["安装预检只解析 Mach-O Header/Load Commands 身份字段；不解析 Objective-C。"] : []))
                } catch {
                    components.append(.init(relativePath: relative, kind: kind, byteCount: size, sha256: digest,
                        diagnostics: ["Binary Intelligence Core 无法解析该 Mach-O：\(error.localizedDescription)"]))
                }
            } else if lower.hasSuffix(".plist") {
                let isFilter = E1FilterPlistInspector.inspect(data).isValidFilter
                components.append(.init(relativePath: relative, kind: lower.hasSuffix("info.plist") ? .informationPlist : (isFilter ? .filterPlist : .resource),
                    byteCount: size, sha256: digest))
            } else {
                components.append(.init(relativePath: relative, kind: .resource, byteCount: size, sha256: digest))
            }
        }
        return components
    }

    private func analyzeStagedComponents(_ staging: ComponentStagingReport, analyzeMachO: Bool, identityOnly: Bool = false) async throws -> [E1PayloadComponentEvidence] {
        var result: [E1PayloadComponentEvidence] = []
        for entry in staging.entries {
            switch entry.kind {
            case .directory:
                result.append(.init(relativePath: entry.relativePath, kind: .directory))
            case .symlink:
                result.append(.init(relativePath: entry.relativePath, kind: .symlink,
                    diagnostics: ["归档符号链接只保留元数据，不跟随读取。" ]))
            case .file:
                let url = staging.stagingRoot.appendingPathComponent(entry.relativePath)
                let data = try Data(contentsOf: url, options: [.mappedIfSafe])
                let digest = SHA256Digest.hex(data)
                let lower = entry.relativePath.lowercased()
                var kind: E1PayloadComponentKind = .resource
                var report: BinaryEvidenceReport?
                if BinaryFileMagic.isMachO(data) {
                    kind = lower.hasSuffix(".dylib") ? .dynamicLibrary : .machO
                    if !analyzeMachO && !identityOnly {
                        result.append(.init(relativePath: entry.relativePath, kind: kind, byteCount: UInt64(data.count), sha256: digest,
                            diagnostics: ["安装预检模式：仅识别 Mach-O Magic 和 SHA256；未解析 Objective-C。"]))
                        continue
                    }
                    do {
                        let capabilities: Set<BinaryAnalysisCapability> = identityOnly && !analyzeMachO
                            ? [.machOHeader, .universalBinary, .loadCommands]
                            : [.machOHeader, .universalBinary, .loadCommands, .sections, .dependencies, .symbolTable, .exports, .binds, .linkEdit, .chainedFixups, .objectiveCSections, .objectiveCMetadata]
                        report = try await binaryEvidenceProvider.analyze(.init(inputID: "e1-zip-\(digest)", relativePath: entry.relativePath,
                            data: data, expectedSHA256: digest, requestedCapabilities: capabilities))
                    } catch {
                        // A malformed binary does not invalidate the otherwise safe ZIP inventory;
                        // preserve the component and attach a per-component diagnostic.
                        result.append(.init(relativePath: entry.relativePath, kind: kind, byteCount: UInt64(data.count),
                            sha256: digest, diagnostics: ["Mach-O 证据无法解析：\(error.localizedDescription)"]))
                        continue
                    }
                } else if lower.hasSuffix("/info.plist") { kind = .informationPlist }
                else if lower.hasSuffix(".plist") {
                    if E1FilterPlistInspector.inspect(data).isValidFilter { kind = .filterPlist }
                } else if lower.hasSuffix(".app") { kind = .applicationBundle }
                else if lower.hasPrefix("usr/bin/") || lower.hasPrefix("usr/sbin/") || lower.hasPrefix("bin/") || lower.hasPrefix("sbin/") { kind = .executable }
                result.append(.init(relativePath: entry.relativePath, kind: kind, byteCount: UInt64(data.count), sha256: digest,
                    binaryEvidence: report, diagnostics: identityOnly && !analyzeMachO
                        ? ["安装预检只解析 Mach-O Header/Load Commands 身份字段；不解析 Objective-C。"] : []))
            }
        }
        return result
    }

    private func classifyBusinessType(components: [E1PayloadComponentEvidence]) -> E1PackageBusinessType {
        let paths = components.map { $0.relativePath.lowercased() }
        let hasPluginLayout = paths.contains { $0.contains("mobilesubstrate/dynamiclibraries/") || $0.contains("tweakinject/") || $0.contains("substrate/dynamiclibraries/") || $0.contains("preferencebundles/") }
        let hasPairedEvidence = components.contains { $0.kind == .dynamicLibrary } && components.contains { $0.kind == .filterPlist }
        let hasSoftware = paths.contains { $0.hasPrefix("applications/") || $0.hasPrefix("var/jb/applications/") || $0.hasPrefix("usr/bin/") || $0.hasPrefix("usr/sbin/") || $0.hasPrefix("usr/libexec/") || $0.contains("launchdaemons/") }
        let plugin = hasPluginLayout && components.contains { $0.kind == .dynamicLibrary } || hasPairedEvidence
        if plugin && hasSoftware { return .mixed }
        if plugin { return .plugin }
        if hasSoftware { return .software }
        return .unknown
    }

    private func classifyBatchComposition(_ kinds: [E1InputKind]) -> E1BatchCompositionKind {
        if kinds.count == 1 {
            switch kinds[0] {
            case .deb, .unverifiedDEB: return .singleDEB
            case .zip: return .singleZIP
            case .directory, .bundleDirectory, .applicationBundle, .frameworkBundle: return .bundleOrDirectory
            case .dylib, .machO, .filterPlist, .propertyList: return .standaloneComponents
            case .genericArchive: return .multipleArchives
            default: return .unknown
            }
        }
        if kinds.allSatisfy({ $0 == .deb || $0 == .unverifiedDEB }) { return .multipleDEBs }
        if kinds.allSatisfy({ $0 == .dylib || $0 == .machO || $0 == .filterPlist || $0 == .propertyList }) { return .standaloneComponents }
        if kinds.allSatisfy({ $0 == .zip || $0 == .genericArchive }) { return .multipleArchives }
        return .mixedInputs
    }

    private func classifyBatchBusinessType(inputs: [E1AnalyzedInput], pluginGroups: [E1PluginComponentGroup]) -> E1PackageBusinessType {
        let debTypes = inputs.compactMap { $0.debEvidence?.businessType }.filter { $0 != .unknown }
        let nonDEBTypes = inputs.filter { $0.debEvidence == nil }.map(\.businessType).filter { $0 != .unknown }
        let hasPairedPlugin = pluginGroups.contains { $0.pairingStatus == .paired }
        let hasUnresolvedPluginParts = pluginGroups.contains { $0.pairingStatus != .paired }
        let allTypes = debTypes + nonDEBTypes + (hasPairedPlugin ? [.plugin] : [])
        let hasPlugin = allTypes.contains(.plugin)
        let hasSoftware = allTypes.contains(.software)
        if allTypes.contains(.mixed) || (hasPlugin && hasSoftware) { return .mixed }
        if hasPlugin && (!hasUnresolvedPluginParts || !debTypes.isEmpty) { return .plugin }
        if hasSoftware && !hasPlugin { return .software }
        return .unknown
    }

    private func buildPluginGroups(inputs: [E1AnalyzedInput], stagingRoot: URL) -> [E1PluginComponentGroup] {
        struct Candidate { let path: String; let scope: String; let directory: String; let stem: String; let targets: [String]; let valid: Bool }
        var dylibs: [Candidate] = [], plists: [Candidate] = []
        for input in inputs {
            let isArchiveTree = input.kind == .zip || input.kind == .directory || input.kind == .bundleDirectory || input.kind == .applicationBundle || input.kind == .frameworkBundle
            let scope = isArchiveTree ? input.stagedRelativePath.lowercased() : "standalone"
            for component in input.components {
                let path = component.relativePath
                let url = URL(fileURLWithPath: path)
                let stem = url.deletingPathExtension().lastPathComponent.lowercased()
                let directory = url.deletingLastPathComponent().path.lowercased()
                if component.kind == .dynamicLibrary {
                    dylibs.append(Candidate(path: input.stagedRelativePath + "/" + path, scope: scope, directory: directory, stem: stem, targets: [], valid: true))
                } else if component.kind == .filterPlist {
                    let componentRoot = input.componentRootRelativePath.map { stagingRoot.appendingPathComponent($0, isDirectory: true) } ?? stagingRoot
                    let plistURL = componentRoot.appendingPathComponent(path)
                    let filter = (try? Data(contentsOf: plistURL)).map(E1FilterPlistInspector.inspect)
                    plists.append(Candidate(path: input.stagedRelativePath + "/" + path, scope: scope, directory: directory, stem: stem,
                        targets: filter?.targetIdentifiers ?? [], valid: filter?.isValidFilter ?? false))
                }
            }
        }
        var groups: [E1PluginComponentGroup] = []
        var consumedD = Set<String>(), consumedP = Set<String>()
        let keys = Set((dylibs.map { $0.scope + "|" + $0.directory + "|" + $0.stem } + plists.map { $0.scope + "|" + $0.directory + "|" + $0.stem })).sorted()
        for key in keys {
            let ds = dylibs.filter { $0.scope + "|" + $0.directory + "|" + $0.stem == key }
            let ps = plists.filter { $0.scope + "|" + $0.directory + "|" + $0.stem == key }
            guard !ds.isEmpty || !ps.isEmpty else { continue }
            let status: E1PluginPairingStatus = ds.count == 1 && ps.count == 1 ? .paired : (ds.count > 1 || ps.count > 1 ? .ambiguous : (ds.isEmpty ? .missingDylib : .missingPlist))
            let dpaths = ds.map(\.path).sorted(), ppaths = ps.map(\.path).sorted()
            consumedD.formUnion(dpaths); consumedP.formUnion(ppaths)
            groups.append(.init(groupIdentifier: key, dylibPaths: dpaths, plistPaths: ppaths, pairingStatus: status,
                filterTargetIdentifiers: Array(Set(ps.flatMap(\.targets))).sorted(),
                diagnostics: status == .paired ? [] : ["Dylib/Filter Plist 配对未唯一确认：\(status.rawValue)。"] ))
        }
        let remainingD = dylibs.filter { !consumedD.contains($0.path) }
        let remainingP = plists.filter { !consumedP.contains($0.path) }
        if remainingD.count == 1 && remainingP.count == 1 {
            groups.append(.init(groupIdentifier: "standalone-unique-pair", dylibPaths: [remainingD[0].path], plistPaths: [remainingP[0].path], pairingStatus: .paired,
                filterTargetIdentifiers: remainingP[0].targets,
                diagnostics: ["文件名不同，但当前批次仅有一个剩余 Dylib 与一个剩余有效 Filter Plist；按唯一候选配对，仍需后续业务核验。"] ))
        } else {
            for item in remainingD { groups.append(.init(groupIdentifier: item.path, dylibPaths: [item.path], plistPaths: [], pairingStatus: .missingPlist, diagnostics: ["Dylib 缺少唯一 Filter Plist 配对。"] )) }
            for item in remainingP { groups.append(.init(groupIdentifier: item.path, dylibPaths: [], plistPaths: [item.path], pairingStatus: .missingDylib, diagnostics: ["Filter Plist 缺少唯一 Dylib 配对。"] )) }
        }
        return groups.sorted { $0.groupIdentifier < $1.groupIdentifier }
    }

}
