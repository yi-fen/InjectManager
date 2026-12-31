import Foundation
import CSQLite

/// Consumer-owned durable receipt of invalidation work. One database is provisioned per E1-E9
/// domain; it records that the domain must revalidate its own authoritative state, without
/// claiming that the revalidation itself has completed.
public actor SQLiteBusinessDataConsumerInvalidationStore: BusinessDataRecoveryStateRecording {
    public let consumer: BusinessDataDomain
    private var db: OpaquePointer?

    public init(consumer: BusinessDataDomain, databaseURL: URL) throws {
        self.consumer = consumer
        try FileManager.default.createDirectory(at: databaseURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        guard sqlite3_open_v2(databaseURL.path, &db, SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else {
            throw SharedBusinessDataPersistenceError.open
        }
        sqlite3_busy_timeout(db, 5000)
        try Self.exec(db, """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS consumer_invalidation_schema(version INTEGER PRIMARY KEY, applied_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS consumer_invalidation_receipts(
          event_id TEXT PRIMARY KEY, consumer TEXT NOT NULL, source_owner TEXT NOT NULL,
          source_kind TEXT NOT NULL, source_entity_id TEXT NOT NULL, source_revision INTEGER NOT NULL,
          reason TEXT NOT NULL, created_at REAL NOT NULL, recorded_at REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS consumer_invalidation_revision ON consumer_invalidation_receipts(source_owner,source_kind,source_entity_id,source_revision);
        CREATE TABLE IF NOT EXISTS consumer_dependency_verifications(
          event_id TEXT PRIMARY KEY REFERENCES consumer_invalidation_receipts(event_id) ON DELETE CASCADE,
          event_revision INTEGER NOT NULL, observed_revision INTEGER, state TEXT NOT NULL,
          verified_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS consumer_recovery_outcomes(
          event_id TEXT PRIMARY KEY REFERENCES consumer_invalidation_receipts(event_id) ON DELETE CASCADE,
          outcome TEXT NOT NULL, updated_at REAL NOT NULL);
        INSERT OR IGNORE INTO consumer_invalidation_schema(version,applied_at) VALUES(2,strftime('%s','now'));
        """)
    }
    deinit { if let db { sqlite3_close(db) } }

    public func record(_ event: SharedBusinessDataInvalidation) async throws {
        guard event.consumer == consumer, !event.id.isEmpty, event.sourceRevision > 0 else {
            throw SharedBusinessDataError.invalidContract
        }
        let sql = "INSERT OR IGNORE INTO consumer_invalidation_receipts(event_id,consumer,source_owner,source_kind,source_entity_id,source_revision,reason,created_at,recorded_at) VALUES(?,?,?,?,?,?,?,?,?)"
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SharedBusinessDataPersistenceError.query }
        defer { sqlite3_finalize(statement) }
        Self.bind(event.id, statement, 1); Self.bind(consumer.rawValue, statement, 2)
        Self.bind(event.sourceOwner.rawValue, statement, 3); Self.bind(event.sourceKind.rawValue, statement, 4)
        Self.bind(event.sourceEntityID, statement, 5); sqlite3_bind_int64(statement, 6, sqlite3_int64(event.sourceRevision))
        Self.bind(event.reason, statement, 7); sqlite3_bind_double(statement, 8, event.createdAt.timeIntervalSince1970)
        sqlite3_bind_double(statement, 9, Date().timeIntervalSince1970)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw SharedBusinessDataPersistenceError.write }
    }

    public func record(_ event: SharedBusinessDataInvalidation, verification: BusinessDataDependencyVerification) async throws {
        guard verification.eventID == event.id, verification.consumer == consumer,
              verification.sourceOwner == event.sourceOwner, verification.sourceKind == event.sourceKind,
              verification.sourceEntityID == event.sourceEntityID,
              verification.eventRevision == event.sourceRevision else { throw SharedBusinessDataError.invalidContract }
        try await record(event)
        var statement: OpaquePointer?
        let sql = "INSERT INTO consumer_dependency_verifications(event_id,event_revision,observed_revision,state,verified_at) VALUES(?,?,?,?,?) ON CONFLICT(event_id) DO UPDATE SET event_revision=excluded.event_revision,observed_revision=excluded.observed_revision,state=excluded.state,verified_at=excluded.verified_at"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SharedBusinessDataPersistenceError.query }
        defer { sqlite3_finalize(statement) }
        Self.bind(event.id, statement, 1)
        sqlite3_bind_int64(statement, 2, sqlite3_int64(verification.eventRevision))
        if let revision = verification.observedRevision { sqlite3_bind_int64(statement, 3, sqlite3_int64(revision)) } else { sqlite3_bind_null(statement, 3) }
        Self.bind(verification.state.rawValue, statement, 4)
        sqlite3_bind_double(statement, 5, verification.verifiedAt.timeIntervalSince1970)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw SharedBusinessDataPersistenceError.write }
    }

    public func recordRecoveryOutcome(eventID: String, outcome: BusinessDataRecoveryOutcome) async throws {
        var statement: OpaquePointer?
        let sql = "INSERT INTO consumer_recovery_outcomes(event_id,outcome,updated_at) VALUES(?,?,?) ON CONFLICT(event_id) DO UPDATE SET outcome=excluded.outcome,updated_at=excluded.updated_at"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SharedBusinessDataPersistenceError.query }
        defer { sqlite3_finalize(statement) }
        Self.bind(eventID, statement, 1); Self.bind(outcome.rawValue, statement, 2)
        sqlite3_bind_double(statement, 3, Date().timeIntervalSince1970)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw SharedBusinessDataPersistenceError.write }
    }

    public func recoveryOutcome(eventID: String) async throws -> String? {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT outcome FROM consumer_recovery_outcomes WHERE event_id=?", -1, &statement, nil) == SQLITE_OK, let statement else { throw SharedBusinessDataPersistenceError.query }
        defer { sqlite3_finalize(statement) }; Self.bind(eventID, statement, 1)
        guard sqlite3_step(statement) == SQLITE_ROW else { return nil }; return Self.string(statement, 0)
    }

    public func dependencyVerificationState(eventID: String) async throws -> String? {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT state FROM consumer_dependency_verifications WHERE event_id=?", -1, &statement, nil) == SQLITE_OK, let statement else { throw SharedBusinessDataPersistenceError.query }
        defer { sqlite3_finalize(statement) }; Self.bind(eventID, statement, 1)
        guard sqlite3_step(statement) == SQLITE_ROW else { return nil }; return Self.string(statement, 0)
    }

    public func pendingReceipts(limit: Int = 500) async throws -> [String] {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT event_id FROM consumer_invalidation_receipts ORDER BY recorded_at DESC LIMIT ?", -1, &statement, nil) == SQLITE_OK, let statement else { throw SharedBusinessDataPersistenceError.query }
        defer { sqlite3_finalize(statement) }; sqlite3_bind_int(statement, 1, Int32(max(1, min(limit, 5000))))
        var values: [String] = []; while sqlite3_step(statement) == SQLITE_ROW { values.append(Self.string(statement, 0)) }; return values
    }

    public func integrityCheck() async throws -> Bool {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &statement, nil) == SQLITE_OK, let statement else { throw SharedBusinessDataPersistenceError.query }
        defer { sqlite3_finalize(statement) }; return sqlite3_step(statement) == SQLITE_ROW && Self.string(statement, 0) == "ok"
    }

    private static func exec(_ db: OpaquePointer?, _ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw SharedBusinessDataPersistenceError.transaction }
    }
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    private static func bind(_ value: String, _ statement: OpaquePointer, _ index: Int32) { sqlite3_bind_text(statement, index, value, -1, transient) }
    private static func string(_ statement: OpaquePointer, _ column: Int32) -> String {
        guard let value = sqlite3_column_text(statement, column) else { return "" }; return String(cString: value)
    }
}
