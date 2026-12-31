import Foundation
import CSQLite

private actor SQLiteJSONAnalysisStore {
    private var db: OpaquePointer?
    init(url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else { throw SQLiteBusinessAnalysisStoreError.open }
        sqlite3_busy_timeout(db, 5_000)
        guard sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS business_analysis_records(entity_id TEXT PRIMARY KEY NOT NULL, revision INTEGER NOT NULL, updated_at REAL NOT NULL, payload BLOB NOT NULL, payload_sha256 TEXT NOT NULL); CREATE TABLE IF NOT EXISTS business_analysis_freshness(entity_id TEXT PRIMARY KEY NOT NULL, is_stale INTEGER NOT NULL, reason TEXT NOT NULL, source_event_id TEXT NOT NULL, updated_at REAL NOT NULL); CREATE TABLE IF NOT EXISTS business_analysis_recovery_outcomes(event_id TEXT PRIMARY KEY NOT NULL, outcome TEXT NOT NULL, updated_at REAL NOT NULL);", nil, nil, nil) == SQLITE_OK else { sqlite3_close(db); self.db = nil; throw SQLiteBusinessAnalysisStoreError.schema }
    }
    deinit { if let db { sqlite3_close(db) } }
    func save<T: Encodable & Sendable>(_ value: T, id: String, revision: UInt64) throws {
        guard let db, !id.isEmpty, revision > 0 else { throw SQLiteBusinessAnalysisStoreError.invalid }
        let payload = try JSONEncoder.businessDataEncoder.encode(value); let digest = SHA256Hasher.hash(payload)
        var check: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT revision FROM business_analysis_records WHERE entity_id=?", -1, &check, nil) == SQLITE_OK, let check else { throw SQLiteBusinessAnalysisStoreError.sql }
        defer { sqlite3_finalize(check) }; bind(id, check, 1)
        let rc = sqlite3_step(check)
        if rc == SQLITE_ROW, UInt64(sqlite3_column_int64(check, 0)) > revision { throw SQLiteBusinessAnalysisStoreError.staleRevision }
        if rc != SQLITE_ROW && rc != SQLITE_DONE { throw SQLiteBusinessAnalysisStoreError.sql }
        var statement: OpaquePointer?
        let sql = "INSERT INTO business_analysis_records(entity_id,revision,updated_at,payload,payload_sha256) VALUES(?,?,?,?,?) ON CONFLICT(entity_id) DO UPDATE SET revision=excluded.revision,updated_at=excluded.updated_at,payload=excluded.payload,payload_sha256=excluded.payload_sha256 WHERE excluded.revision>=business_analysis_records.revision"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteBusinessAnalysisStoreError.sql }
        defer { sqlite3_finalize(statement) }; bind(id, statement, 1); sqlite3_bind_int64(statement, 2, Int64(revision)); sqlite3_bind_double(statement, 3, Date().timeIntervalSince1970)
        let blob = payload.withUnsafeBytes { sqlite3_bind_blob(statement, 4, $0.baseAddress, Int32($0.count), Self.transient) }
        bind(digest, statement, 5)
        guard blob == SQLITE_OK, sqlite3_step(statement) == SQLITE_DONE else { throw SQLiteBusinessAnalysisStoreError.sql }
        guard sqlite3_changes(db) == 1 else { throw SQLiteBusinessAnalysisStoreError.staleRevision }
        var freshness: OpaquePointer?
        guard sqlite3_prepare_v2(db, "DELETE FROM business_analysis_freshness WHERE entity_id=?", -1, &freshness, nil) == SQLITE_OK, let freshness else { throw SQLiteBusinessAnalysisStoreError.sql }
        defer { sqlite3_finalize(freshness) }; Self.bind(id, freshness, 1)
        guard sqlite3_step(freshness) == SQLITE_DONE else { throw SQLiteBusinessAnalysisStoreError.sql }
    }
    func find<T: Decodable>(_ type: T.Type, id: String) throws -> T? {
        if try isStale(id) { return nil }
        return try query(type, sql: "SELECT payload,payload_sha256 FROM business_analysis_records WHERE entity_id=?", id: id).first
    }
    func all<T: Decodable>(_ type: T.Type) throws -> [T] {
        let rows = try query(type, sql: "SELECT payload,payload_sha256 FROM business_analysis_records ORDER BY entity_id", id: nil)
        guard let db else { throw SQLiteBusinessAnalysisStoreError.open }
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT entity_id FROM business_analysis_freshness WHERE is_stale=1", -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteBusinessAnalysisStoreError.sql }
        defer { sqlite3_finalize(statement) }; var stale = Set<String>()
        while sqlite3_step(statement) == SQLITE_ROW { stale.insert(Self.text(statement, 0)) }
        // Entity IDs in the payload are canonical keys; stale rows are excluded from republishing/consumption.
        return rows.filter { value in
            if let value = value as? E3PluginAnalysisRecord { return !stale.contains(value.pluginIdentifier) }
            if let value = value as? E4ApplicationTargetRecord { return !stale.contains(value.bundleIdentifier.lowercased()) }
            return true
        }
    }
    private func isStale(_ id: String) throws -> Bool {
        guard let db else { throw SQLiteBusinessAnalysisStoreError.open }; var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT 1 FROM business_analysis_freshness WHERE entity_id=? AND is_stale=1 LIMIT 1", -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteBusinessAnalysisStoreError.sql }
        defer { sqlite3_finalize(statement) }; Self.bind(id, statement, 1); return sqlite3_step(statement) == SQLITE_ROW
    }
    func markAllStale(reason: String, sourceEventID: String) throws {
        guard let db else { throw SQLiteBusinessAnalysisStoreError.open }
        let sql = "INSERT INTO business_analysis_freshness(entity_id,is_stale,reason,source_event_id,updated_at) SELECT entity_id,1,?,?,? FROM business_analysis_records WHERE 1 ON CONFLICT(entity_id) DO UPDATE SET is_stale=1,reason=excluded.reason,source_event_id=excluded.source_event_id,updated_at=excluded.updated_at"
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteBusinessAnalysisStoreError.sql }
        defer { sqlite3_finalize(statement) }; Self.bind(reason, statement, 1); Self.bind(sourceEventID, statement, 2); sqlite3_bind_double(statement, 3, Date().timeIntervalSince1970)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw SQLiteBusinessAnalysisStoreError.sql }
    }
    func recordRecoveryOutcome(eventID: String, outcome: BusinessDataRecoveryOutcome) throws {
        guard let db, !eventID.isEmpty else { throw SQLiteBusinessAnalysisStoreError.invalid }
        var statement: OpaquePointer?
        let sql = "INSERT INTO business_analysis_recovery_outcomes(event_id,outcome,updated_at) VALUES(?,?,?) ON CONFLICT(event_id) DO UPDATE SET outcome=excluded.outcome,updated_at=excluded.updated_at"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteBusinessAnalysisStoreError.sql }
        defer { sqlite3_finalize(statement) }; Self.bind(eventID, statement, 1); Self.bind(outcome.rawValue, statement, 2)
        sqlite3_bind_double(statement, 3, Date().timeIntervalSince1970)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw SQLiteBusinessAnalysisStoreError.sql }
    }
    func staleEntityIDs() throws -> [String] {
        guard let db else { throw SQLiteBusinessAnalysisStoreError.open }; var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT entity_id FROM business_analysis_freshness WHERE is_stale=1 ORDER BY entity_id", -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteBusinessAnalysisStoreError.sql }
        defer { sqlite3_finalize(statement) }; var values: [String] = []
        while sqlite3_step(statement) == SQLITE_ROW { values.append(Self.text(statement, 0)) }; return values
    }
    private func query<T: Decodable>(_ type: T.Type, sql: String, id: String?) throws -> [T] {
        guard let db else { throw SQLiteBusinessAnalysisStoreError.open }; var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteBusinessAnalysisStoreError.sql }
        defer { sqlite3_finalize(statement) }; if let id { Self.bind(id, statement, 1) }
        var result: [T] = []
        while true { let rc = sqlite3_step(statement); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW, let blob = sqlite3_column_blob(statement, 0) else { throw SQLiteBusinessAnalysisStoreError.sql }
            let count = Int(sqlite3_column_bytes(statement, 0)); guard count > 0, count <= 16 * 1024 * 1024 else { throw SQLiteBusinessAnalysisStoreError.invalid }
            let data = Data(bytes: blob, count: count); let expected = Self.text(statement, 1); guard SHA256Hasher.hash(data) == expected else { throw SQLiteBusinessAnalysisStoreError.integrity }
            result.append(try JSONDecoder.businessDataDecoder.decode(type, from: data))
        }; return result
    }
    private static func bind(_ value: String, _ statement: OpaquePointer, _ index: Int32) { sqlite3_bind_text(statement, index, value, -1, transient) }
    private func bind(_ value: String, _ statement: OpaquePointer, _ index: Int32) { Self.bind(value, statement, index) }
    private static func text(_ statement: OpaquePointer, _ index: Int32) -> String { guard let value = sqlite3_column_text(statement, index) else { return "" }; return String(cString: value) }
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
}

public struct SQLiteE3PluginAnalysisRepository: E3PluginAnalysisRepository, BusinessAnalysisFreshnessManaging, BusinessDataRecoveryOutcomeRecording, Sendable {
    private let store: SQLiteJSONAnalysisStore
    public init(databaseURL: URL) throws { store = try SQLiteJSONAnalysisStore(url: databaseURL) }
    public func save(_ record: E3PluginAnalysisRecord, revision: UInt64) async throws { try await store.save(record, id: record.pluginIdentifier, revision: revision) }
    public func find(pluginIdentifier: String) async throws -> E3PluginAnalysisRecord? { try await store.find(E3PluginAnalysisRecord.self, id: pluginIdentifier) }
    public func all() async throws -> [E3PluginAnalysisRecord] { try await store.all(E3PluginAnalysisRecord.self) }
    public func markAllStale(reason: String, sourceEventID: String) async throws { try await store.markAllStale(reason: reason, sourceEventID: sourceEventID) }
    public func staleEntityIDs() async throws -> [String] { try await store.staleEntityIDs() }
    public func recordRecoveryOutcome(eventID: String, outcome: BusinessDataRecoveryOutcome) async throws { try await store.recordRecoveryOutcome(eventID: eventID, outcome: outcome) }
}

public struct SQLiteE4ApplicationAnalysisRepository: E4ApplicationAnalysisRepository, BusinessAnalysisFreshnessManaging, BusinessDataRecoveryOutcomeRecording, Sendable {
    private let store: SQLiteJSONAnalysisStore
    public init(databaseURL: URL) throws { store = try SQLiteJSONAnalysisStore(url: databaseURL) }
    public func save(_ record: E4ApplicationTargetRecord, revision: UInt64) async throws { try await store.save(record, id: record.bundleIdentifier.lowercased(), revision: revision) }
    public func find(bundleIdentifier: String) async throws -> E4ApplicationTargetRecord? { try await store.find(E4ApplicationTargetRecord.self, id: bundleIdentifier.lowercased()) }
    public func all() async throws -> [E4ApplicationTargetRecord] { try await store.all(E4ApplicationTargetRecord.self) }
    public func markAllStale(reason: String, sourceEventID: String) async throws { try await store.markAllStale(reason: reason, sourceEventID: sourceEventID) }
    public func staleEntityIDs() async throws -> [String] { try await store.staleEntityIDs() }
    public func recordRecoveryOutcome(eventID: String, outcome: BusinessDataRecoveryOutcome) async throws { try await store.recordRecoveryOutcome(eventID: eventID, outcome: outcome) }
}
public protocol BusinessAnalysisFreshnessManaging: Sendable {
    func markAllStale(reason: String, sourceEventID: String) async throws
    func staleEntityIDs() async throws -> [String]
}
public enum SQLiteBusinessAnalysisStoreError: Error { case open, schema, sql, invalid, staleRevision, integrity }
