import Foundation
import InjectManagerRuntimeBridgeC

/// Conservative 环境检测 baseline. It is read-only and emits evidence instead of guessing
/// from one path name. RootHide's randomized root must come from a runtime/libroot
/// provider or executable-adjacent `.jbroot` link and carry a verified BaseBin signature;
/// a `/var/jb` compatibility symlink is never accepted as a Rootless root.
public struct DeviceEnvironmentDetector: DeviceEnvironmentDetecting, Sendable {
    public typealias RootProvider = @Sendable () -> String?
    private let rootHideRootProvider: RootProvider
    private let bootstrapRootProvider: RootProvider
    private let executableAdjacentRootProvider: RootProvider
    private let fileManager: FileManager

    public init(rootHideRootProvider: RootProvider? = nil,
                bootstrapRootProvider: RootProvider? = nil,
                executableAdjacentRootProvider: RootProvider? = nil,
                fileManager: FileManager = .default) {
        self.rootHideRootProvider = rootHideRootProvider ?? { RuntimeJailbreakBridge.snapshot().rootHideJBRoot }
        self.bootstrapRootProvider = bootstrapRootProvider ?? { RuntimeJailbreakBridge.snapshot().librootJBRootPrefix }
        self.executableAdjacentRootProvider = executableAdjacentRootProvider ?? { RuntimeJailbreakBridge.executableAdjacentJBRoot() }
        self.fileManager = fileManager
    }

    public func detect() async -> DeviceEnvironmentSnapshot {
        await Task.detached(priority: .utility) {
            self.detectSynchronously()
        }.value
    }

    private func detectSynchronously() -> DeviceEnvironmentSnapshot {
        let fm = fileManager
        var rootHideEvidence: [EnvironmentEvidence] = []
        var rootlessEvidence: [EnvironmentEvidence] = []
        var rootfulEvidence: [EnvironmentEvidence] = []
        var acceptedRoot: String?
        var acceptedSource = "unresolved"

        let rootHideCandidates = Array(Set([
            rootHideRootProvider(), bootstrapRootProvider(), executableAdjacentRootProvider()
        ].compactMap(Self.normalizeRoot)))
        var verifiedRootHideRoots = Set<String>()
        for candidate in rootHideCandidates where Self.isDirectory(candidate, fm: fm) && !Self.isSymbolicLink(candidate, fm: fm) {
            let versionMarker = candidate + "/basebin/.version-roothide"
            let hooksBinary = candidate + "/basebin/roothidehooks.dylib"
            let runtimeBinary = candidate + "/basebin/libroothider.dylib"
            let hasVersionMarker = Self.isRegularFile(versionMarker, fm: fm)
            let hasHooksBinary = Self.isRegularFile(hooksBinary, fm: fm)
            let hasRuntimeBinary = Self.isRegularFile(runtimeBinary, fm: fm)
            if hasVersionMarker {
                rootHideEvidence.append(.init(identifier: "roothide.version-marker", observedValue: "regular file present", source: versionMarker, strength: .decisive))
            } else if hasHooksBinary && hasRuntimeBinary {
                // RootHide BaseBin builds ship both runtime components. A single
                // stray component is not sufficient to classify the environment.
                rootHideEvidence.append(.init(identifier: "roothide.hooks", observedValue: "regular file present", source: hooksBinary, strength: .decisive))
                rootHideEvidence.append(.init(identifier: "roothide.runtime", observedValue: "regular file present", source: runtimeBinary, strength: .decisive))
            } else {
                if hasHooksBinary { rootHideEvidence.append(.init(identifier: "roothide.hooks-incomplete-pair", observedValue: "single component present; pair incomplete", source: hooksBinary, strength: .insufficient)) }
                if hasRuntimeBinary { rootHideEvidence.append(.init(identifier: "roothide.runtime-incomplete-pair", observedValue: "single component present; pair incomplete", source: runtimeBinary, strength: .insufficient)) }
            }
            if Self.isRegularFile(candidate + "/var/lib/dpkg/status", fm: fm) || Self.isRegularFile(candidate + "/Library/dpkg/status", fm: fm) {
                rootHideEvidence.append(.init(identifier: "roothide.dpkg-database", observedValue: "present", source: candidate, strength: .supporting))
            }
            if hasVersionMarker || (hasHooksBinary && hasRuntimeBinary) {
                verifiedRootHideRoots.insert(candidate)
            }
        }
        if verifiedRootHideRoots.count == 1, let candidate = verifiedRootHideRoots.first {
            acceptedRoot = candidate
            acceptedSource = "validated RootHide BaseBin signature via runtime/libroot/executable-adjacent root"
        } else if verifiedRootHideRoots.count > 1 {
            rootHideEvidence.append(.init(identifier: "roothide.root-ambiguous", observedValue: "multiple candidate roots contain RootHide signatures", source: verifiedRootHideRoots.sorted().joined(separator: ";"), strength: .conflicting))
        }

        // libroot_get_jbroot_prefix locates a bootstrap root but does not identify
        // its family. RootHide markers are checked above first. The conventional
        // /var/jb fallback is accepted only when it is a real directory, not a
        // RootHide compatibility symlink.
        var bootstrapCandidates = [bootstrapRootProvider()].compactMap(Self.normalizeRoot)
        if !Self.isSymbolicLink("/var/jb", fm: fm) { bootstrapCandidates.append("/var/jb") }
        for candidate in Array(Set(bootstrapCandidates)) {
            guard Self.isDirectory(candidate, fm: fm), !Self.isSymbolicLink(candidate, fm: fm) else { continue }
            if verifiedRootHideRoots.contains(candidate) { continue }
            let rootlessRoot = candidate
            let hasDpkg = Self.isRegularFile(rootlessRoot + "/usr/bin/dpkg", fm: fm)
                || Self.isRegularFile(rootlessRoot + "/bin/dpkg", fm: fm)
                || Self.isRegularFile(rootlessRoot + "/var/lib/dpkg/status", fm: fm)
            let hasAPT = Self.isDirectory(rootlessRoot + "/etc/apt", fm: fm)
            let hasInjectionLayout = Self.isDirectory(rootlessRoot + "/usr/lib/TweakInject", fm: fm)
                || Self.isDirectory(rootlessRoot + "/Library/MobileSubstrate/DynamicLibraries", fm: fm)
                || Self.isRegularFile(rootlessRoot + "/basebin/rootlesshooks.dylib", fm: fm)
            if hasDpkg { rootlessEvidence.append(.init(identifier: "rootless.dpkg", observedValue: "present", source: rootlessRoot, strength: .supporting)) }
            if hasAPT { rootlessEvidence.append(.init(identifier: "rootless.apt-layout", observedValue: "present", source: rootlessRoot + "/etc/apt", strength: .supporting)) }
            if hasInjectionLayout { rootlessEvidence.append(.init(identifier: "rootless.injection-layout", observedValue: "present", source: rootlessRoot, strength: .decisive)) }
            if hasDpkg && hasAPT && hasInjectionLayout && verifiedRootHideRoots.isEmpty {
                rootlessEvidence.append(.init(identifier: "rootless.bootstrap-layout", observedValue: "cross-validated", source: rootlessRoot, strength: .decisive))
                acceptedRoot = rootlessRoot
                acceptedSource = candidate == "/var/jb" ? "/var/jb (non-symlink layout-verified)" : "libroot_get_jbroot_prefix (layout-verified)"
            }
        }

        // Rootful is recognized only when the root filesystem itself contains a
        // coherent package-manager + APT + injection layout. Otherwise remain Unknown.
        let rootfulDpkg = Self.isRegularFile("/var/lib/dpkg/status", fm: fm) && Self.isRegularFile("/usr/bin/dpkg", fm: fm)
        let rootfulAPT = Self.isDirectory("/etc/apt", fm: fm)
        let rootfulInjection = Self.isDirectory("/usr/lib/TweakInject", fm: fm)
            || Self.isDirectory("/Library/MobileSubstrate/DynamicLibraries", fm: fm)
            || Self.isDirectory("/Library/Substitute/DynamicLibraries", fm: fm)
        if rootfulDpkg { rootfulEvidence.append(.init(identifier: "rootful.dpkg", observedValue: "present", source: "/var/lib/dpkg/status", strength: .supporting)) }
        if rootfulAPT { rootfulEvidence.append(.init(identifier: "rootful.apt-layout", observedValue: "present", source: "/etc/apt", strength: .supporting)) }
        if rootfulInjection { rootfulEvidence.append(.init(identifier: "rootful.injection-layout", observedValue: "present", source: "/usr/lib or /Library injection directory", strength: .decisive)) }
        if rootfulDpkg && rootfulAPT && rootfulInjection && rootlessEvidence.isEmpty && rootHideEvidence.isEmpty {
            acceptedRoot = "/"
            acceptedSource = "root-filesystem-layout"
        }

        let detected: DeviceEnvironmentKind
        let allEvidence = rootHideEvidence + rootlessEvidence + rootfulEvidence
        let strongKinds = [
            !verifiedRootHideRoots.isEmpty,
            rootlessEvidence.contains(where: { $0.identifier == "rootless.injection-layout" }) && rootlessEvidence.contains(where: { $0.identifier == "rootless.dpkg" }),
            rootfulDpkg && rootfulAPT && rootfulInjection
        ].filter { $0 }.count
        let conflict = strongKinds > 1 || verifiedRootHideRoots.count > 1
        if conflict {
            detected = .unknown
        } else if acceptedRoot != nil && !verifiedRootHideRoots.isEmpty {
            // RootHide BaseBin markers are environment-specific. A readable DPKG
            // database is useful corroboration, but is not a prerequisite: a damaged,
            // relocated or temporarily unavailable package database must not erase
            // a decisive RootHide identity marker.
            detected = .rootHide
        } else if acceptedRoot != nil && rootlessEvidence.contains(where: { $0.identifier == "rootless.injection-layout" }) {
            detected = .rootless
        } else if acceptedRoot == "/" {
            detected = .rootful
        } else {
            detected = .unknown
        }

        var evidence = allEvidence
        if conflict {
            evidence.append(.init(identifier: "environment.conflict", observedValue: "multiple environment signatures", source: "evidence-resolution", strength: .conflicting))
        }
        if detected == .unknown {
            evidence.append(.init(identifier: "environment.insufficient", observedValue: "no unique, cross-validated jailbreak layout", source: "environment-detector", strength: .insufficient))
        }
        return DeviceEnvironmentSnapshot(environment: detected,
            jailbreakRoot: detected == .rootful ? "/" : (detected == .unknown ? nil : acceptedRoot),
            rootSource: detected == .unknown ? "unresolved" : acceptedSource,
            osVersion: ProcessInfo.processInfo.operatingSystemVersionString,
            architecture: Self.currentArchitecture, evidence: evidence, hasConflict: conflict)
    }

    private static var currentArchitecture: String {
        #if arch(arm64e)
        return "arm64e"
        #elseif arch(arm64)
        return "arm64"
        #elseif arch(x86_64)
        return "x86_64"
        #else
        return "unknown"
        #endif
    }

    private static func normalizeRoot(_ raw: String?) -> String? {
        guard let raw, raw.hasPrefix("/"), !raw.contains("/../"), !raw.hasSuffix("/.."), !raw.contains("\\") else { return nil }
        let path = URL(fileURLWithPath: raw).standardizedFileURL.path
        return path == "/" ? nil : path
    }
    private static func isSymbolicLink(_ path: String, fm: FileManager) -> Bool {
        (try? fm.destinationOfSymbolicLink(atPath: path)) != nil
    }
    private static func isDirectory(_ path: String, fm: FileManager) -> Bool {
        guard let values = try? URL(fileURLWithPath: path).resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]) else { return false }
        return values.isDirectory == true && values.isSymbolicLink != true
    }
    private static func isRegularFile(_ path: String, fm: FileManager) -> Bool {
        guard let values = try? URL(fileURLWithPath: path).resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]) else { return false }
        return values.isRegularFile == true && values.isSymbolicLink != true
    }
}


