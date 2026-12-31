import Foundation
import CSQLite

/// E2-owned evidence persistence. InstallJob is a foreign business identity, not a
/// cross-database SQLite foreign key; Application validates the binding before save/read.
public actor SQLiteE2EvidenceRepository: E2EvidenceRepository {
    private var db: OpaquePointer?
    public init(databaseURL: URL) throws {
        try FileManager.default.createDirectory(at: databaseURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        guard sqlite3_open_v2(databaseURL.path, &db, SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else {
            throw SQLiteE2EvidenceRepositoryError.open
        }
        sqlite3_busy_timeout(db, 5_000)
        guard sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS e2_evidence_records(job_id TEXT NOT NULL, source_sha256 TEXT NOT NULL, manifest_digest TEXT NOT NULL, evidence_digest TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(job_id,source_sha256,manifest_digest)); CREATE INDEX IF NOT EXISTS idx_e2_evidence_expiry ON e2_evidence_records(expires_at);", nil, nil, nil) == SQLITE_OK else {
            sqlite3_close(db); self.db = nil; throw SQLiteE2EvidenceRepositoryError.schema
        }
    }
    deinit { if let db { sqlite3_close(db) } }

    public func save(_ record: E2EvidenceRecord) async throws {
        guard record.isValid(now: Date(), job: record.installJobIdentifier, manifest: record.inputManifestDigest,
            e1Digest: record.e1EvidenceDigest, source: record.sourceSHA256,
            environment: record.assessment.environmentFingerprint) else { throw SQLiteE2EvidenceRepositoryError.invalid }
        let db = try requireDB(); let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let payload = try encoder.encode(record)
        try exec(db, "BEGIN IMMEDIATE;")
        do {
            let sql = "INSERT INTO e2_evidence_records(job_id,source_sha256,manifest_digest,evidence_digest,created_at,expires_at,payload) VALUES(?,?,?,?,?,?,?) ON CONFLICT(job_id,source_sha256,manifest_digest) DO UPDATE SET evidence_digest=excluded.evidence_digest,created_at=excluded.created_at,expires_at=excluded.expires_at,payload=excluded.payload"
            var statement: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteE2EvidenceRepositoryError.sql }
            defer { sqlite3_finalize(statement) }
            bind(record.installJobIdentifier, statement, 1); bind(record.sourceSHA256, statement, 2); bind(record.inputManifestDigest, statement, 3)
            bind(record.evidenceDigest, statement, 4); sqlite3_bind_double(statement, 5, record.createdAt.timeIntervalSince1970); sqlite3_bind_double(statement, 6, record.expiresAt.timeIntervalSince1970)
            let rc = payload.withUnsafeBytes { sqlite3_bind_blob(statement, 7, $0.baseAddress, Int32($0.count), Self.transient) }
            guard rc == SQLITE_OK, sqlite3_step(statement) == SQLITE_DONE else { throw SQLiteE2EvidenceRepositoryError.sql }
            try exec(db, "COMMIT;")
        } catch { try? exec(db, "ROLLBACK;"); throw error }
    }

    public func find(jobIdentifier: String, sourceSHA256: String, inputManifestDigest: String) async throws -> E2EvidenceRecord? {
        let db = try requireDB(); var statement: OpaquePointer?
        let sql = "SELECT payload FROM e2_evidence_records WHERE job_id=? AND source_sha256=? AND manifest_digest=? AND expires_at>?"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteE2EvidenceRepositoryError.sql }
        defer { sqlite3_finalize(statement) }
        bind(jobIdentifier, statement, 1); bind(sourceSHA256, statement, 2); bind(inputManifestDigest, statement, 3); sqlite3_bind_double(statement, 4, Date().timeIntervalSince1970)
        let rc = sqlite3_step(statement); if rc == SQLITE_DONE { return nil }
        guard rc == SQLITE_ROW, let blob = sqlite3_column_blob(statement, 0) else { throw SQLiteE2EvidenceRepositoryError.sql }
        let count = Int(sqlite3_column_bytes(statement, 0)); guard count > 0, count <= 8 * 1024 * 1024 else { throw SQLiteE2EvidenceRepositoryError.invalid }
        return try JSONDecoder().decode(E2EvidenceRecord.self, from: Data(bytes: blob, count: count))
    }

    public func allRecords() async throws -> [E2EvidenceRecord] {
        let db = try requireDB(); var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT payload FROM e2_evidence_records WHERE expires_at>? ORDER BY created_at DESC", -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteE2EvidenceRepositoryError.sql }
        defer { sqlite3_finalize(statement) }; sqlite3_bind_double(statement, 1, Date().timeIntervalSince1970)
        var records: [E2EvidenceRecord] = []
        while true {
            let rc = sqlite3_step(statement); if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW, let blob = sqlite3_column_blob(statement, 0) else { throw SQLiteE2EvidenceRepositoryError.sql }
            let count = Int(sqlite3_column_bytes(statement, 0)); guard count > 0, count <= 8 * 1024 * 1024 else { throw SQLiteE2EvidenceRepositoryError.invalid }
            let record = try JSONDecoder().decode(E2EvidenceRecord.self, from: Data(bytes: blob, count: count))
            if record.isValid(now: Date(), job: record.installJobIdentifier, manifest: record.inputManifestDigest,
                e1Digest: record.e1EvidenceDigest, source: record.sourceSHA256,
                environment: record.assessment.environmentFingerprint) { records.append(record) }
        }
        return records
    }

    private func requireDB() throws -> OpaquePointer { guard let db else { throw SQLiteE2EvidenceRepositoryError.open }; return db }
    private func exec(_ db: OpaquePointer, _ sql: String) throws { guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw SQLiteE2EvidenceRepositoryError.sql } }
    private func bind(_ value: String, _ statement: OpaquePointer, _ index: Int32) { sqlite3_bind_text(statement, index, value, -1, Self.transient) }
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
}
public enum SQLiteE2EvidenceRepositoryError: Error { case open, schema, sql, invalid }
