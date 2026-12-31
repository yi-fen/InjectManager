import Foundation

/// Read-only filesystem boundary. A symlink is never accepted as a primary framework
/// binary; it is reported separately as a compatibility surface.
public struct FrameworkFileAccess: Sendable {
    public let isRegularFile: @Sendable (String) -> Bool
    public let isDirectory: @Sendable (String) -> Bool
    public let isSymlink: @Sendable (String) -> Bool
    public let symlinkDestination: @Sendable (String) -> String?
    public let readText: @Sendable (String) -> String?
    public let hasMachOMagic: @Sendable (String) -> Bool

    public init(isRegularFile: @escaping @Sendable (String) -> Bool = { Self.regularFile($0) },
                isDirectory: @escaping @Sendable (String) -> Bool = { Self.directory($0) },
                isSymlink: @escaping @Sendable (String) -> Bool = { Self.symlink($0) },
                symlinkDestination: @escaping @Sendable (String) -> String? = { Self.destination($0) },
                readText: @escaping @Sendable (String) -> String? = { Self.text($0) },
                hasMachOMagic: @escaping @Sendable (String) -> Bool = { Self.machOMagic($0) }) {
        self.isRegularFile = isRegularFile; self.isDirectory = isDirectory; self.isSymlink = isSymlink
        self.symlinkDestination = symlinkDestination; self.readText = readText; self.hasMachOMagic = hasMachOMagic
    }

    public static func regularFile(_ path: String) -> Bool {
        guard let values = try? URL(fileURLWithPath: path).resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]) else { return false }
        return values.isRegularFile == true && values.isSymbolicLink != true
    }
    public static func directory(_ path: String) -> Bool {
        guard let values = try? URL(fileURLWithPath: path).resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]) else { return false }
        return values.isDirectory == true && values.isSymbolicLink != true
    }
    public static func symlink(_ path: String) -> Bool { (try? FileManager.default.destinationOfSymbolicLink(atPath: path)) != nil }
    public static func destination(_ path: String) -> String? {
        guard let raw = try? FileManager.default.destinationOfSymbolicLink(atPath: path) else { return nil }
        let value = raw.hasPrefix("/") ? URL(fileURLWithPath: raw) : URL(fileURLWithPath: path).deletingLastPathComponent().appendingPathComponent(raw)
        return value.standardizedFileURL.path
    }
    public static func text(_ path: String) -> String? {
        guard regularFile(path),
              let values = try? URL(fileURLWithPath: path).resourceValues(forKeys: [.fileSizeKey]),
              let size = values.fileSize, size <= 8 * 1024 * 1024,
              let handle = try? FileHandle(forReadingFrom: URL(fileURLWithPath: path)) else { return nil }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: 8 * 1024 * 1024 + 1), data.count <= 8 * 1024 * 1024 else { return nil }
        return String(data: data, encoding: .utf8)
    }
    public static func machOMagic(_ path: String) -> Bool {
        guard regularFile(path), let handle = try? FileHandle(forReadingFrom: URL(fileURLWithPath: path)),
              let bytes = try? handle.read(upToCount: 4), bytes.count == 4 else { return false }
        return BinaryFileMagic.isMachO(bytes)
    }
}

private struct FrameworkPackageInfo {
    let identifier: String
    let version: String?
    let provides: String?
    let statusPath: String
}

/// 环境检测 framework identity scanner. It never dlopens a framework or executes a loader.
/// Identity requires a real Mach-O implementation binary; compatibility symlinks and
/// directory names are recorded but cannot establish framework identity.
public struct InjectionFrameworkDetectorService: InjectionFrameworkDetecting, Sendable {
    private let files: FrameworkFileAccess
    private let rootHideRootProvider: @Sendable () -> String?
    private let librootRootProvider: @Sendable () -> String?
    private let adjacentRootProvider: @Sendable () -> String?

    public init(files: FrameworkFileAccess = .init(),
                rootHideRoot: @escaping @Sendable () -> String? = { RuntimeJailbreakBridge.snapshot().rootHideJBRoot },
                librootRoot: @escaping @Sendable () -> String? = { RuntimeJailbreakBridge.snapshot().librootJBRootPrefix },
                adjacentRoot: @escaping @Sendable () -> String? = { RuntimeJailbreakBridge.executableAdjacentJBRoot() }) {
        self.files = files; self.rootHideRootProvider = rootHideRoot
        self.librootRootProvider = librootRoot; self.adjacentRootProvider = adjacentRoot
    }

    public func detect(in environment: DeviceEnvironmentSnapshot) async -> InjectionFrameworkSnapshot {
        guard environment.environment != .unknown, !environment.hasConflict,
              let trustedRoot = Self.normalize(environment.jailbreakRoot) else {
            return .init(evidence: [.init(identifier: "framework.detection-blocked", observedValue: "environment or bootstrap root is untrusted", source: "environment-detector", strength: .insufficient)])
        }
        // The environment detector has already resolved and cross-validated the
        // bootstrap root. Do not scan unrelated roots returned by secondary providers:
        // stale/mixed providers can otherwise create false multi-framework conflicts.
        // Provider values are accepted only as corroboration when they resolve to the
        // exact same trusted root.
        let corroboratingRoots: [String?] = environment.environment == .rootHide
            ? [rootHideRootProvider(), adjacentRootProvider()]
            : (environment.environment == .rootless ? [librootRootProvider()] : [])
        let roots = Array(Set(([trustedRoot] + corroboratingRoots.compactMap(Self.normalize).filter { $0 == trustedRoot }))).sorted()
        guard !roots.isEmpty else {
            return .init(evidence: [.init(identifier: "framework.root-unavailable", observedValue: "no trusted framework root", source: "environment-detector", strength: .insufficient)])
        }

        var findings: [InjectionFrameworkSnapshot] = []
        var aliasEvidence: [InjectionFrameworkEvidence] = []
        var surfaces = Set<FrameworkCompatibilitySurface>()
        for root in roots {
            findings += detectAtRoot(root)
            let aliases = detectCompatibilitySurfaces(root: root)
            surfaces.formUnion(aliases.surfaces); aliasEvidence += aliases.evidence
        }
        let grouped = Dictionary(grouping: findings, by: \.framework)
        let identities = grouped.keys.filter { $0 != .unknown }
        if identities.count > 1 {
            let names = identities.map(\.rawValue).sorted()
            let conflict = "发现多个独立框架主实现：" + names.joined(separator: "、")
            return .init(framework: .unknown, installationState: .conflicting, runtimeState: .unknown,
                         compatibilitySurfaces: surfaces.sorted { $0.rawValue < $1.rawValue },
                         evidence: findings.flatMap(\.evidence) + aliasEvidence + [
                            .init(identifier: "framework.identity-conflict", observedValue: conflict, source: "environment resolver", strength: .conflicting)
                         ], conflicts: [conflict])
        }
        guard let identity = identities.first, let selected = grouped[identity]?.first else {
            return .init(framework: .unknown, installationState: .notDetected, runtimeState: .unknown,
                         compatibilitySurfaces: surfaces.sorted { $0.rawValue < $1.rawValue },
                         evidence: aliasEvidence + [.init(identifier: "framework.no-primary-signature", observedValue: "未发现可验证的框架主实现 Mach-O", source: roots.joined(separator: ";"), strength: .insufficient)])
        }
        return .init(framework: selected.framework, packageIdentifier: selected.packageIdentifier, version: selected.version, installationState: .installed,
                     runtimeState: selected.runtimeState, capabilities: selected.capabilities,
                     compatibilitySurfaces: Array(Set(selected.compatibilitySurfaces + Array(surfaces))).sorted { $0.rawValue < $1.rawValue },
                     evidence: selected.evidence + aliasEvidence, conflicts: [])
    }

    private func detectAtRoot(_ rawRoot: String) -> [InjectionFrameworkSnapshot] {
        let root = rawRoot == "/" ? "" : rawRoot
        var results: [InjectionFrameworkSnapshot] = []
        let statusPaths = [root + "/var/lib/dpkg/status", root + "/Library/dpkg/status"]
        let statusPath = statusPaths.first(where: { files.isRegularFile($0) }) ?? (root + "/var/lib/dpkg/status")

        let elleCore = root + "/usr/lib/libellekit.dylib"
        let elleInject = root + "/usr/lib/TweakInject"
        let elleLoader = root + "/usr/libexec/ellekit/loader"
        if files.isRegularFile(elleCore), files.hasMachOMagic(elleCore),
           files.isDirectory(elleInject) || (files.isRegularFile(elleLoader) && files.hasMachOMagic(elleLoader)) {
            let package = packageInfo(statusPath: statusPath, identifiers: ["ellekit"])
            var evidence = [
                InjectionFrameworkEvidence(identifier: "ellekit.core-binary", observedValue: "Mach-O present", source: elleCore, strength: .decisive),
                InjectionFrameworkEvidence(identifier: "ellekit.injection-directory", observedValue: files.isDirectory(elleInject) ? "present" : "not found", source: elleInject, strength: files.isDirectory(elleInject) ? .strong : .insufficient)
            ]
            let loaderFound = files.isRegularFile(elleLoader) && files.hasMachOMagic(elleLoader)
            if loaderFound { evidence.append(.init(identifier: "ellekit.loader", observedValue: "Mach-O present", source: elleLoader, strength: .strong)) }
            if let package { evidence.append(.init(identifier: "ellekit.package", observedValue: "\(package.identifier) \(package.version ?? "")", source: package.statusPath, strength: .strong)) }
            if let provides = package?.provides?.lowercased() {
                if provides.contains("mobilesubstrate") { evidence.append(.init(identifier: "ellekit.provides-substrate", observedValue: "mobilesubstrate", source: statusPath, strength: .aliasOnly)) }
                if provides.contains("org.coolstar.libhooker") { evidence.append(.init(identifier: "ellekit.provides-libhooker", observedValue: "org.coolstar.libhooker", source: statusPath, strength: .aliasOnly)) }
            }
            evidence.append(.init(identifier: "capability.filter-plists", observedValue: "需按当前 loader 版本及 Filter 格式进一步验证", source: "Theos/TweakInject documentation", strength: .insufficient))
            // Report API compatibility separately from filesystem aliases. The latter
            // are added only when their actual path/symlink is observed below.
            var compat: [FrameworkCompatibilitySurface] = [.substrateAPI]
            if package?.provides?.lowercased().contains("org.coolstar.libhooker") == true { compat.append(.libhookerAPI) }
            results.append(.init(framework: .elleKit, packageIdentifier: package?.identifier, version: package?.version, installationState: .installed,
                runtimeState: loaderFound ? .loaderDetected : .unknown,
                capabilities: .init(filterPlists: .unknown, substrateAPI: .supported, libhookerAPI: .supported,
                                    managedInjectionDirectory: files.isDirectory(elleInject) ? .supported : .unknown),
                compatibilitySurfaces: compat, evidence: evidence))
        }

        let substituteCandidates = [root + "/usr/lib/libsubstitute.0.dylib", root + "/usr/lib/libsubstitute.dylib"]
        let substitutePackage = packageInfo(statusPath: statusPath, identifiers: ["com.ex.substitute", "science.xnu.substitute"])
        // libhooker itself ships real libsubstrate/libsubstitute compatibility shim
        // binaries. Require Substitute's own installed package record to avoid treating
        // those shims as a second independent injection framework.
        if let package = substitutePackage,
           let binary = substituteCandidates.first(where: { files.isRegularFile($0) && files.hasMachOMagic($0) }) {
            let dir = root + "/Library/Substitute/DynamicLibraries"
            var evidence = [InjectionFrameworkEvidence(identifier: "substitute.core-binary", observedValue: "Mach-O present", source: binary, strength: .decisive),
                            .init(identifier: "substitute.package", observedValue: "\(package.identifier) \(package.version ?? "")", source: statusPath, strength: .strong)]
            if files.isDirectory(dir) { evidence.append(.init(identifier: "substitute.injection-directory", observedValue: "present", source: dir, strength: .strong)) }
            evidence.append(.init(identifier: "capability.filter-plists", observedValue: "按 Substrate-compatible filter 机制处理；仍需设备验证", source: "Substitute upstream README", strength: .supporting))
            results.append(.init(framework: .substitute, packageIdentifier: package.identifier, version: package.version, installationState: .installed, runtimeState: .unknown,
                capabilities: .init(filterPlists: .unknown, substrateAPI: .supported, managedInjectionDirectory: files.isDirectory(dir) ? .supported : .unknown),
                compatibilitySurfaces: [.substrateAPI], evidence: evidence))
        }

        let hookerCandidates = [root + "/usr/lib/libhooker.dylib", root + "/usr/lib/libhooker/libhooker.dylib"]
        if let binary = hookerCandidates.first(where: { files.isRegularFile($0) && files.hasMachOMagic($0) }) {
            let package = packageInfo(statusPath: statusPath, identifiers: ["org.coolstar.libhooker"])
            var evidence = [InjectionFrameworkEvidence(identifier: "libhooker.core-binary", observedValue: "Mach-O present", source: binary, strength: .decisive)]
            if let package { evidence.append(.init(identifier: "libhooker.package", observedValue: "\(package.identifier) \(package.version ?? "")", source: statusPath, strength: .strong)) }
            let tweakInjectLoader = root + "/usr/lib/TweakInject.dylib"
            if files.isRegularFile(tweakInjectLoader) && files.hasMachOMagic(tweakInjectLoader) {
                evidence.append(.init(identifier: "libhooker.tweakinject-loader", observedValue: "Mach-O present", source: tweakInjectLoader, strength: .strong))
            }
            var compatibility: [FrameworkCompatibilitySurface] = [.libhookerAPI]
            for shim in ["libsubstrate.dylib", "libsubstitute.dylib"] {
                let shimPath = root + "/usr/lib/" + shim
                if files.isRegularFile(shimPath) && files.hasMachOMagic(shimPath) {
                    evidence.append(.init(identifier: "libhooker.compatibility-shim", observedValue: shim, source: shimPath, strength: .aliasOnly))
                    if shim == "libsubstrate.dylib" { compatibility.append(.substrateAPI) }
                }
            }
            results.append(.init(framework: .libhooker, packageIdentifier: package?.identifier, version: package?.version, installationState: .installed, runtimeState: .unknown,
                capabilities: .init(filterPlists: .unknown, libhookerAPI: .supported), compatibilitySurfaces: compatibility, evidence: evidence))
        }

        let substrateFramework = root + "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"
        let substratePackage = packageInfo(statusPath: statusPath, identifiers: ["mobilesubstrate"])
        if files.isRegularFile(substrateFramework), files.hasMachOMagic(substrateFramework), substratePackage != nil {
            results.append(.init(framework: .cydiaSubstrate, packageIdentifier: substratePackage?.identifier, version: substratePackage?.version, installationState: .installed, runtimeState: .unknown,
                capabilities: .init(filterPlists: .unknown, substrateAPI: .supported),
                compatibilitySurfaces: [.substrateAPI, .cydiaSubstrateFramework],
                evidence: [.init(identifier: "substrate.framework-binary", observedValue: "Mach-O present", source: substrateFramework, strength: .decisive),
                           .init(identifier: "substrate.package", observedValue: "mobilesubstrate \(substratePackage?.version ?? "")", source: statusPath, strength: .strong)]))
        }
        return results
    }

    private func detectCompatibilitySurfaces(root rawRoot: String) -> (surfaces: [FrameworkCompatibilitySurface], evidence: [InjectionFrameworkEvidence]) {
        let root = rawRoot == "/" ? "" : rawRoot
        var surfaces = Set<FrameworkCompatibilitySurface>(); var evidence: [InjectionFrameworkEvidence] = []
        let dirs: [(String, FrameworkCompatibilitySurface)] = [
            (root + "/usr/lib/TweakInject", .tweakInjectDirectory),
            (root + "/Library/MobileSubstrate/DynamicLibraries", .mobileSubstrateDirectory)
        ]
        for (path, surface) in dirs where files.isDirectory(path) {
            surfaces.insert(surface)
            evidence.append(.init(identifier: "compat.\(surface.rawValue)", observedValue: "directory present", source: path, strength: .aliasOnly))
        }
        let symlinkAliases: [(String, FrameworkCompatibilitySurface)] = [
            (root + "/usr/lib/libsubstrate.dylib", .substrateAPI),
            (root + "/usr/lib/libhooker.dylib", .libhookerAPI),
            (root + "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate", .cydiaSubstrateFramework),
            (root + "/Library/MobileSubstrate/DynamicLibraries", .mobileSubstrateDirectory)
        ]
        for (path, surface) in symlinkAliases where files.isSymlink(path) {
            guard let destination = files.symlinkDestination(path) else { continue }
            surfaces.insert(surface)
            evidence.append(.init(identifier: "compat.alias.\(surface.rawValue)", observedValue: "symlink → \(destination)", source: path, strength: .aliasOnly))
        }
        return (surfaces.sorted { $0.rawValue < $1.rawValue }, evidence)
    }

    private func packageInfo(statusPath: String, identifiers: Set<String>) -> FrameworkPackageInfo? {
        guard let text = files.readText(statusPath) else { return nil }
        let paragraphs = text.components(separatedBy: "\n\n")
        for paragraph in paragraphs {
            var fields: [String: String] = [:]
            var currentKey: String?
            for rawLine in paragraph.components(separatedBy: .newlines) {
                if rawLine.hasPrefix(" ") || rawLine.hasPrefix("\t") {
                    if let key = currentKey { fields[key, default: ""] += "\n" + rawLine.trimmingCharacters(in: .whitespaces) }
                    continue
                }
                guard let colon = rawLine.firstIndex(of: ":") else { currentKey = nil; continue }
                let key = String(rawLine[..<colon])
                let value = String(rawLine[rawLine.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                fields[key] = value; currentKey = key
            }
            let statusParts = (fields["Status"] ?? "").split(whereSeparator: \.isWhitespace)
            guard let id = fields["Package"], identifiers.contains(id),
                  statusParts.count >= 3, statusParts[1] == "ok", statusParts[2] == "installed" else { continue }
            return .init(identifier: id, version: fields["Version"], provides: fields["Provides"], statusPath: statusPath)
        }
        return nil
    }

    private static func normalize(_ raw: String?) -> String? {
        guard let raw, raw.hasPrefix("/"), !raw.contains("\\"), !raw.split(separator: "/").contains("..") else { return nil }
        let path = URL(fileURLWithPath: raw).standardizedFileURL.path
        return path == "/" ? "/" : path
    }
}
