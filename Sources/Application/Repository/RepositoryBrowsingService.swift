import Foundation
/// Search fields exposed by the remote package browser.
public enum RepositorySearchScope: String, CaseIterable, Identifiable, Hashable, Sendable {
    case all = "全部"
    case packageIdentifier = "包标识"
    case nameAndDescription = "名称与描述"
    case source = "软件源"
    public var id: String { rawValue }
}

/// E9 remote-catalog queries. Repository identity is retained throughout browsing;
/// identical Debian package IDs from different sources are never silently merged.
public struct RepositoryBrowsingService: Sendable {
    public init() {}

    public func categories(repositoryID: UUID, packages: [RepositoryPackageRecord]) -> [RepositoryCategory] {
        let scoped = packages.filter { $0.repositoryID == repositoryID && $0.trust == .authenticated }
        let groups = Dictionary(grouping: scoped) { record -> String in
            let raw = record.section?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return raw.isEmpty ? "未分类" : raw
        }
        return groups.map { RepositoryCategory(section: $0.key, packageCount: $0.value.count) }
            .sorted { $0.section.localizedCaseInsensitiveCompare($1.section) == .orderedAscending }
    }

    public func packages(repositoryID: UUID, section: String, packages: [RepositoryPackageRecord], query: String = "") -> [RepositoryPackageRecord] {
        packages.filter { package in
            guard package.repositoryID == repositoryID, package.trust == .authenticated else { return false }
            let rawSection = package.section?.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalizedSection = (rawSection?.isEmpty == false ? rawSection! : "未分类")
            guard normalizedSection == section else { return false }
            return matches(package, query: query, scope: .all)
        }.sorted(by: packageOrder)
    }

    /// Searches only enabled sources. Multi-word queries use AND semantics, so every
    /// token must match within the selected searchable fields. Results remain source- and
    /// version-specific; no cross-source package coalescing occurs here.
    public func search(query: String, repositories: [RepositoryRecord], packages: [RepositoryPackageRecord], scope: RepositorySearchScope = .all) -> [RepositoryPackageRecord] {
        let enabled = Set(repositories.filter(\.isEnabled).map(\.id))
        return packages.filter { enabled.contains($0.repositoryID) && $0.trust == .authenticated && matches($0, query: query, scope: scope) }
            .sorted {
                let lhsRank = relevance($0, query: query, scope: scope)
                let rhsRank = relevance($1, query: query, scope: scope)
                if lhsRank != rhsRank { return lhsRank < rhsRank }
                return packageOrder($0, $1)
            }
    }

    private func matches(_ package: RepositoryPackageRecord, query: String, scope: RepositorySearchScope) -> Bool {
        let tokens = query.split(whereSeparator: \.isWhitespace).map(String.init)
        guard !tokens.isEmpty else { return true }
        let fields: [String]
        switch scope {
        case .all:
            fields = [package.name, package.packageIdentifier, package.version, package.description,
                      package.section, package.repositoryName, package.maintainer, package.author]
                .compactMap { $0 }
        case .packageIdentifier:
            fields = [package.packageIdentifier]
        case .nameAndDescription:
            fields = [package.name, package.description].compactMap { $0 }
        case .source:
            fields = [package.repositoryName]
        }
        let searchable = fields.joined(separator: " ").folding(options: [.diacriticInsensitive, .caseInsensitive], locale: .current)
        return tokens.allSatisfy { token in
            searchable.contains(token.folding(options: [.diacriticInsensitive, .caseInsensitive], locale: .current))
        }
    }

    private func relevance(_ package: RepositoryPackageRecord, query: String, scope: RepositorySearchScope) -> Int {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines).folding(options: [.diacriticInsensitive, .caseInsensitive], locale: .current)
        guard !term.isEmpty else { return 10 }
        let identifier = package.packageIdentifier.folding(options: [.diacriticInsensitive, .caseInsensitive], locale: .current)
        let name = (package.name ?? "").folding(options: [.diacriticInsensitive, .caseInsensitive], locale: .current)
        switch scope {
        case .all, .packageIdentifier:
            if identifier == term { return 0 }
            if identifier.hasPrefix(term) { return 1 }
        default: break
        }
        if scope == .all || scope == .nameAndDescription {
            if name == term { return 2 }
            if name.hasPrefix(term) { return 3 }
        }
        return 4
    }

    private func packageOrder(_ lhs: RepositoryPackageRecord, _ rhs: RepositoryPackageRecord) -> Bool {
        let nameOrder = (lhs.name ?? lhs.packageIdentifier).localizedCaseInsensitiveCompare(rhs.name ?? rhs.packageIdentifier)
        if nameOrder != .orderedSame { return nameOrder == .orderedAscending }
        let sourceOrder = lhs.repositoryName.localizedCaseInsensitiveCompare(rhs.repositoryName)
        if sourceOrder != .orderedSame { return sourceOrder == .orderedAscending }
        let versionOrder = DebianVersionComparator().compare(lhs.version, rhs.version)
        if versionOrder != .orderedSame { return versionOrder == .orderedDescending }
        return lhs.architecture < rhs.architecture
    }
}
