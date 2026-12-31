import Foundation

/// Read-only platform identity probe. Compile-time architecture is distinguished from
/// runtime OS version; iOS build version is read only when the system plist is accessible.
public struct PlatformEnvironmentProbe: PlatformEnvironmentIdentifying, Sendable {
    public init() {}
    public func identifyPlatform() -> PlatformEnvironmentIdentity {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return .init(platform: Self.currentPlatform,
                     operatingSystemVersion: ProcessInfo.processInfo.operatingSystemVersionString,
                     architecture: Self.currentArchitecture,
                     osMajorVersion: version.majorVersion, osMinorVersion: version.minorVersion,
                     osPatchVersion: version.patchVersion, buildVersion: Self.systemBuildVersion)
    }
    private static var systemBuildVersion: String? {
        let url = URL(fileURLWithPath: "/System/Library/CoreServices/SystemVersion.plist")
        guard let data = try? Data(contentsOf: url, options: [.mappedIfSafe]),
              let value = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else { return nil }
        return value["ProductBuildVersion"] as? String
    }
    public static var currentArchitecture: String {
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
    public static var currentPlatform: String {
        #if os(iOS)
        return "iOS"
        #elseif os(macOS)
        return "macOS"
        #elseif os(tvOS)
        return "tvOS"
        #elseif os(watchOS)
        return "watchOS"
        #else
        return "unknown"
        #endif
    }
}
