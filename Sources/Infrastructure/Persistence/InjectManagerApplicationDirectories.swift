import Foundation

/// System-provided application directories.
///
/// On RootHide, the path returned by FileManager can contain both the root `/var`
/// alias and a jbroot-local `var` compatibility link. Resolve only the directory
/// supplied by the system before appending InjectManager-owned components.
/// The durable file layer continues to use O_NOFOLLOW for those later components.
public enum InjectManagerApplicationDirectories {
    public static func applicationSupportURL(create: Bool = true) throws -> URL {
        let raw = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: create
        )
        return raw.resolvingSymlinksInPath().standardizedFileURL
    }
}
