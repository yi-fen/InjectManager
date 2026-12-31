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

    /// Current local persistence epoch. The pre-Build137 schema/replay state can leave the
    /// launch gate busy after an inventory scan; keep the old directory untouched while
    /// giving read-only test builds a fresh, consistent local database family.
    public static func storageDirectoryURL(create: Bool = true) throws -> URL {
        try applicationSupportURL(create: create)
            .appendingPathComponent("InjectManager-Local-v2", isDirectory: true)
    }
}
