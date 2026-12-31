import Foundation

/// Crash-durable lifecycle journal. Each record is replaced atomically through a pinned
/// directory descriptor; file contents are synchronized before rename and the directory
/// after rename. Corrupt records are surfaced, never silently discarded.
public actor PropertyListE6LifecycleJournalStore: E6LifecycleJournalStore {
    private let root: URL
    public init(root: URL) { self.root = root.standardizedFileURL }

    public func save(_ entry: E6LifecycleJournalEntry) throws {
        guard validIdentifier(entry.journalID) else { throw CocoaError(.fileWriteInvalidFileName) }
        try DurablePOSIXFile.ensurePrivateDirectory(root)
        let destination = root.appendingPathComponent(entry.journalID).appendingPathExtension("plist")
        let data = try PropertyListEncoder().encode(entry)
        try DurablePOSIXFile.writeAtomically(data, to: destination, permissions: 0o600)
    }

    public func loadUnfinished() throws -> [E6LifecycleJournalEntry] {
        let names: [String]
        do { names = try DurablePOSIXFile.listRegularFiles(in: root, suffix: ".plist") }
        catch let failure as DurablePOSIXFile.Failure {
            if case .system(_, let code) = failure, code == ENOENT { return [] }
            throw failure
        }
        return try names.map { name -> E6LifecycleJournalEntry in
            let url = root.appendingPathComponent(name)
            do {
                guard let data = try DurablePOSIXFile.read(url) else {
                    throw JournalStoreError.corruptRecord(name, "record disappeared during read")
                }
                return try PropertyListDecoder().decode(E6LifecycleJournalEntry.self, from: data)
            } catch let error as JournalStoreError { throw error }
            catch { throw JournalStoreError.corruptRecord(name, error.localizedDescription) }
        }.filter { ![.committed, .rolledBack, .failed].contains($0.state) }.sorted { $0.createdAt < $1.createdAt }
    }

    public func loadAll() async throws -> [E6LifecycleJournalEntry] {
        let names: [String]
        do { names = try DurablePOSIXFile.listRegularFiles(in: root, suffix: ".plist") }
        catch let failure as DurablePOSIXFile.Failure {
            if case .system(_, let code) = failure, code == ENOENT { return [] }
            throw failure
        }
        return try names.map { name in
            let url = root.appendingPathComponent(name)
            do {
                guard let data = try DurablePOSIXFile.read(url) else {
                    throw JournalStoreError.corruptRecord(name, "record disappeared during read")
                }
                return try PropertyListDecoder().decode(E6LifecycleJournalEntry.self, from: data)
            } catch let error as JournalStoreError { throw error }
            catch { throw JournalStoreError.corruptRecord(name, error.localizedDescription) }
        }.sorted { $0.createdAt < $1.createdAt }
    }

    public func load(journalID: String) throws -> E6LifecycleJournalEntry? {
        guard validIdentifier(journalID) else { throw CocoaError(.fileReadInvalidFileName) }
        let url = root.appendingPathComponent(journalID).appendingPathExtension("plist")
        let data: Data?
        do { data = try DurablePOSIXFile.read(url) }
        catch let failure as DurablePOSIXFile.Failure {
            if case .system(_, let code) = failure, code == ENOENT { return nil }
            throw failure
        }
        guard let data else { return nil }
        do { return try PropertyListDecoder().decode(E6LifecycleJournalEntry.self, from: data) }
        catch { throw JournalStoreError.corruptRecord(url.lastPathComponent, error.localizedDescription) }
    }

    private func validIdentifier(_ value: String) -> Bool {
        !value.isEmpty && value.range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil
    }
}

public enum JournalStoreError: Error, LocalizedError, Sendable {
    case corruptRecord(String, String)
    public var errorDescription: String? {
        switch self { case let .corruptRecord(name, reason): return "E6 Journal 记录损坏（\(name)）：\(reason)" }
    }
}
