import Foundation

/// Locates the primary on-disk dyld shared-cache files without assuming a particular architecture suffix.
/// The BIC remains responsible for parsing; this locator only identifies candidate regular files.
public struct DefaultDyldSharedCacheLocator: Sendable {
    public let searchDirectories: [URL]

    public init(searchDirectories: [URL]? = nil) {
        #if os(iOS)
        let defaults = ["/System/Library/Caches/com.apple.dyld", "/System/Library/dyld", "/var/db/dyld",
                        "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
                        "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
                        "/var/jb/System/Library/Caches/com.apple.dyld"]
        #elseif os(macOS)
        let defaults = ["/System/Library/dyld", "/System/Library/Caches/com.apple.dyld", "/var/db/dyld",
                        "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
                        "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld"]
        #else
        let defaults: [String] = []
        #endif
        self.searchDirectories = searchDirectories ?? defaults.map { URL(fileURLWithPath: $0, isDirectory: true) }
    }

    public func locatePrimaryCaches() -> [URL] {
        var candidates: [URL] = []
        for directory in searchDirectories {
            guard let values = try? directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
                  values.isDirectory == true, values.isSymbolicLink != true,
                  let enumerator = FileManager.default.enumerator(at: directory,
                    includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey], options: [.skipsSubdirectoryDescendants]) else { continue }
            for case let url as URL in enumerator {
                let name = url.lastPathComponent
                guard name.hasPrefix("dyld_shared_cache_"), url.pathExtension.isEmpty,
                      let item = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
                      item.isRegularFile == true, item.isSymbolicLink != true else { continue }
                candidates.append(url.standardizedFileURL)
            }
        }
        var seen = Set<String>()
        return candidates.sorted { $0.path < $1.path }.filter { seen.insert($0.path).inserted }
    }
}
