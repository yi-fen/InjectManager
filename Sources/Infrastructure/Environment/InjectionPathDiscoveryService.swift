import Foundation

/// 环境检测 injection-location inventory. It reports observed physical paths and symlink aliases;
/// it does not create directories, move files, or infer a loader from an empty directory.
public struct InjectionPathDiscoveryService: InjectionPathDetecting, Sendable {
    private let files: FrameworkFileAccess
    private let rootHidePhysicalPathResolver: @Sendable (String) -> String?
    public init(files: FrameworkFileAccess = .init(),
                rootHidePhysicalPathResolver: @escaping @Sendable (String) -> String? = { RuntimeJailbreakBridge.rootHidePhysicalPath(for: $0) }) {
        self.files = files
        self.rootHidePhysicalPathResolver = rootHidePhysicalPathResolver
    }

    public func detectPaths(in environment: DeviceEnvironmentSnapshot, framework: InjectionFrameworkSnapshot) async -> InjectionPathSnapshot {
        guard environment.environment != .unknown, !environment.hasConflict,
              let rawRoot = environment.jailbreakRoot,
              let normalizedRoot = Self.normalizedAbsolutePath(rawRoot) else {
            return .init(warnings: ["越狱环境或 Bootstrap 根目录未确认，停止注入位置识别。"])
        }
        let root = normalizedRoot == "/" ? "" : normalizedRoot
        func physicalPath(_ logicalSuffix: String) -> String {
            let fallback = root + logicalSuffix
            guard environment.environment == .rootHide,
                  let translated = rootHidePhysicalPathResolver(logicalSuffix),
                  let normalized = Self.normalizedAbsolutePath(translated),
                  normalized == normalizedRoot || normalized.hasPrefix(normalizedRoot == "/" ? "/" : normalizedRoot + "/") else {
                return fallback
            }
            return normalized
        }
        var records: [InjectionPathRecord] = []
        var warnings: [String] = []
        func add(_ path: String, framework kind: InjectionFrameworkKind, role: InjectionPathRole,
                 directory: Bool = false, source: String, confidence: InjectionPathConfidence) {
            let link = files.isSymlink(path)
            let exists = directory ? files.isDirectory(path) || link : files.isRegularFile(path) || link
            guard exists else { return }
            records.append(.init(framework: kind, role: role, path: path, exists: true, isSymbolicLink: link,
                                 resolvedDestination: link ? files.symlinkDestination(path) : nil,
                                 confidence: link ? .aliasOnly : confidence, source: source))
        }
        let kind = framework.framework
        switch kind {
        case .elleKit:
            add(physicalPath("/usr/lib/libellekit.dylib"), framework: kind, role: .frameworkBinary, source: "ElleKit upstream package layout", confidence: .verified)
            add(physicalPath("/usr/libexec/ellekit/loader"), framework: kind, role: .loaderExecutable, source: "ElleKit upstream package layout", confidence: .strong)
            add(physicalPath("/usr/lib/ellekit/libinjector.dylib"), framework: kind, role: .loaderLibrary, source: "ElleKit upstream package layout", confidence: .strong)
            add(physicalPath("/usr/lib/TweakInject"), framework: kind, role: .primaryInjectionDirectory, directory: true, source: "ElleKit canonical TweakInject path", confidence: .verified)
            add(physicalPath("/Library/MobileSubstrate/DynamicLibraries"), framework: kind, role: .compatibilityAlias, directory: true, source: "ElleKit Substrate compatibility symlink", confidence: .aliasOnly)
            add(physicalPath("/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"), framework: kind, role: .compatibilityAlias, source: "ElleKit Substrate API compatibility symlink", confidence: .aliasOnly)
            add(physicalPath("/etc/rc.d/ellekit-loader"), framework: kind, role: .launchDaemonConfiguration, source: "ElleKit package layout", confidence: .supporting)
            add(physicalPath("/usr/lib/TweakInject"), framework: kind, role: .filterPlistDirectory, directory: true, source: "Theos filter plist is colocated with dylib", confidence: .supporting)
        case .substitute:
            add(physicalPath("/usr/lib/libsubstitute.0.dylib"), framework: kind, role: .frameworkBinary, source: "Substitute upstream install name", confidence: .verified)
            add(physicalPath("/usr/lib/libsubstitute.dylib"), framework: kind, role: .frameworkBinary, source: "Substitute upstream install name", confidence: .strong)
            add(physicalPath("/Library/Substitute/DynamicLibraries"), framework: kind, role: .primaryInjectionDirectory, directory: true, source: "Substitute upstream README", confidence: .verified)
            add(physicalPath("/Library/Substitute/DynamicLibraries"), framework: kind, role: .filterPlistDirectory, directory: true, source: "Substrate-compatible dylib + plist layout", confidence: .supporting)
        case .libhooker:
            add(physicalPath("/usr/lib/libhooker.dylib"), framework: kind, role: .frameworkBinary, source: "libhooker upstream build/package layout", confidence: .verified)
            add(physicalPath("/usr/lib/TweakInject.dylib"), framework: kind, role: .loaderLibrary, source: "libhooker package layout", confidence: .strong)
            add(physicalPath("/usr/libexec/libhooker/pspawn_payload.dylib"), framework: kind, role: .loaderLibrary, source: "libhooker package layout", confidence: .strong)
            add(physicalPath("/Library/MobileSubstrate/DynamicLibraries"), framework: kind, role: .compatibilityAlias, directory: true, source: "legacy Substrate-compatible path; not asserted as libhooker canonical", confidence: .aliasOnly)
        case .cydiaSubstrate:
            add(physicalPath("/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"), framework: kind, role: .frameworkBinary, source: "Cydia Substrate Darwin deployment docs", confidence: .verified)
            add(physicalPath("/Library/MobileSubstrate/DynamicLibraries"), framework: kind, role: .primaryInjectionDirectory, directory: true, source: "Cydia Substrate Darwin deployment docs", confidence: .verified)
            add(physicalPath("/Library/MobileSubstrate/DynamicLibraries"), framework: kind, role: .filterPlistDirectory, directory: true, source: "Cydia Substrate filter plist deployment docs", confidence: .supporting)
        case .unknown:
            warnings.append("未识别注入框架；仅记录实际存在的通用注入目录，不推断框架归属，也不生成可部署路径。")
            add(physicalPath("/usr/lib/TweakInject"), framework: .unknown, role: .unknown, directory: true, source: "generic path observation only", confidence: .unknown)
            add(physicalPath("/Library/MobileSubstrate/DynamicLibraries"), framework: .unknown, role: .unknown, directory: true, source: "generic path observation only", confidence: .unknown)
            add(physicalPath("/Library/Substitute/DynamicLibraries"), framework: .unknown, role: .unknown, directory: true, source: "generic path observation only", confidence: .unknown)
        }

        // Modern TweakInject layout is surfaced as a path capability independently of
        // ElleKit/Substitute/libhooker identity. It is not used to infer framework identity.
        for (suffix, role) in [
            ("/Library/TweakInject/Tweaks/DynamicLibraries", InjectionPathRole.primaryInjectionDirectory),
            ("/Library/TweakInject/Tweaks/Bundles", InjectionPathRole.bundleTweakDirectory),
            ("/Library/TweakInject/DisabledTweaks", InjectionPathRole.disabledTweakDirectory)
        ] {
            let path = physicalPath(suffix)
            add(path, framework: kind, role: role, directory: true, source: "TweakInject documented layout", confidence: .strong)
            if role == .primaryInjectionDirectory || role == .bundleTweakDirectory {
                add(path, framework: kind, role: .filterPlistDirectory, directory: true,
                    source: role == .bundleTweakDirectory ? "Bundle filter: Contents/Resources/Filter.plist" : "Bare dylib filter plist is colocated with dylib",
                    confidence: .supporting)
            }
        }
        if records.isEmpty { warnings.append("未发现已知注入框架二进制、Loader 或注入目录。") }
        return .init(records: records.sorted { $0.path == $1.path ? $0.role.rawValue < $1.role.rawValue : $0.path < $1.path }, warnings: warnings)
    }

    private static func normalizedAbsolutePath(_ value: String) -> String? {
        guard value.hasPrefix("/"), !value.contains("\\"), !value.contains("//"),
              !value.split(separator: "/", omittingEmptySubsequences: false).contains(".."),
              !value.split(separator: "/", omittingEmptySubsequences: false).contains(".") else { return nil }
        let normalized = URL(fileURLWithPath: value).standardizedFileURL.path
        return normalized == value ? normalized : nil
    }
}
