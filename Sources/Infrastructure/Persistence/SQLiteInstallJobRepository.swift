import Foundation
import CSQLite
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Normalized SQLite persistence for InstallJob and transition history. Large artifacts remain outside SQLite.
public actor SQLiteInstallJobRepository: InstallJobRepository {
    private var database: OpaquePointer?

    public init(databaseURL: URL) throws {
        let directory = databaseURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(databaseURL.path, &handle, flags, nil) == SQLITE_OK, let handle else {
            let message = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "sqlite3_open_v2 failed"
            if let handle { sqlite3_close(handle) }
            throw SQLiteInstallJobRepositoryError.open(message)
        }
        self.database = handle
        sqlite3_busy_timeout(handle, 5_000)
        try Self.execute(handle, "PRAGMA journal_mode=WAL;")
        try Self.execute(handle, "PRAGMA synchronous=FULL;")
        try Self.execute(handle, "PRAGMA foreign_keys=ON;")
        try Self.execute(handle, "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY NOT NULL, applied_at REAL NOT NULL);")
        try Self.execute(handle, """
        CREATE TABLE IF NOT EXISTS install_jobs (
            job_id TEXT PRIMARY KEY NOT NULL,
            operation TEXT NOT NULL,
            state TEXT NOT NULL,
            revision INTEGER NOT NULL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            last_failure_code TEXT
        );
        CREATE TABLE IF NOT EXISTS install_job_transitions (
            job_id TEXT NOT NULL REFERENCES install_jobs(job_id) ON DELETE CASCADE,
            revision INTEGER NOT NULL,
            from_state TEXT NOT NULL,
            to_state TEXT NOT NULL,
            occurred_at REAL NOT NULL,
            failure_code TEXT,
            PRIMARY KEY(job_id, revision)
        );
        CREATE INDEX IF NOT EXISTS idx_install_jobs_state ON install_jobs(state);
        CREATE TABLE IF NOT EXISTS dpkg_execution_intents (
            job_id TEXT PRIMARY KEY NOT NULL REFERENCES install_jobs(job_id) ON DELETE CASCADE,
            payload BLOB NOT NULL, phase TEXT NOT NULL, updated_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_dpkg_intents_phase ON dpkg_execution_intents(phase);
        """)
        try Self.execute(handle, "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(1, strftime('%s','now'));")
        try Self.execute(handle, "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(2, strftime('%s','now'));")
        // Restrict the database file to the current user where the platform supports POSIX permissions.
        _ = chmod(databaseURL.path, mode_t(S_IRUSR | S_IWUSR))
    }

    deinit { if let database { sqlite3_close(database) } }

    public func insert(_ job: InstallJob) async throws {
        let db = try requireDatabase()
        let statement = try prepare(db, "INSERT INTO install_jobs(job_id,operation,state,revision,created_at,updated_at,last_failure_code) VALUES(?,?,?,?,?,?,?);")
        defer { sqlite3_finalize(statement) }
        bind(job.id.rawValue, to: statement, at: 1)
        bind(job.operation.rawValue, to: statement, at: 2)
        bind(job.state.rawValue, to: statement, at: 3)
        sqlite3_bind_int64(statement, 4, job.revision)
        sqlite3_bind_double(statement, 5, job.createdAt.timeIntervalSince1970)
        sqlite3_bind_double(statement, 6, job.updatedAt.timeIntervalSince1970)
        bind(job.lastFailureCode, to: statement, at: 7)
        try stepDone(db, statement)
    }

    public func update(_ job: InstallJob, expectedRevision: Int64) async throws {
        let db = try requireDatabase()
        guard let old = try load(id: job.id, database: db) else { throw SQLiteInstallJobRepositoryError.notFound(job.id.rawValue) }
        guard old.revision == expectedRevision, job.revision == expectedRevision + 1 else {
            throw SQLiteInstallJobRepositoryError.revisionConflict(expected: expectedRevision, actual: old.revision)
        }
        try Self.execute(db, "BEGIN IMMEDIATE;")
        do {
            let statement = try prepare(db, "UPDATE install_jobs SET state=?,revision=?,updated_at=?,last_failure_code=? WHERE job_id=? AND revision=?;")
            defer { sqlite3_finalize(statement) }
            bind(job.state.rawValue, to: statement, at: 1)
            sqlite3_bind_int64(statement, 2, job.revision)
            sqlite3_bind_double(statement, 3, job.updatedAt.timeIntervalSince1970)
            bind(job.lastFailureCode, to: statement, at: 4)
            bind(job.id.rawValue, to: statement, at: 5)
            sqlite3_bind_int64(statement, 6, expectedRevision)
            try stepDone(db, statement)
            guard sqlite3_changes(db) == 1 else { throw SQLiteInstallJobRepositoryError.revisionConflict(expected: expectedRevision, actual: old.revision) }
            let history = try prepare(db, "INSERT INTO install_job_transitions(job_id,revision,from_state,to_state,occurred_at,failure_code) VALUES(?,?,?,?,?,?);")
            defer { sqlite3_finalize(history) }
            bind(job.id.rawValue, to: history, at: 1)
            sqlite3_bind_int64(history, 2, job.revision)
            bind(old.state.rawValue, to: history, at: 3)
            bind(job.state.rawValue, to: history, at: 4)
            sqlite3_bind_double(history, 5, job.updatedAt.timeIntervalSince1970)
            bind(job.lastFailureCode, to: history, at: 6)
            try stepDone(db, history)
            try Self.execute(db, "COMMIT;")
        } catch {
            try? Self.execute(db, "ROLLBACK;")
            throw error
        }
    }


    public func find(id: InstallJobID) async throws -> InstallJob? {
        let db = try requireDatabase()
        return try load(id: id, database: db)
    }

    private func load(id: InstallJobID, database db: OpaquePointer) throws -> InstallJob? {
        let statement = try prepare(db, "SELECT job_id,operation,state,revision,created_at,updated_at,last_failure_code FROM install_jobs WHERE job_id=?;")
        defer { sqlite3_finalize(statement) }
        bind(id.rawValue, to: statement, at: 1)
        let result = sqlite3_step(statement)
        if result == SQLITE_DONE { return nil }
        guard result == SQLITE_ROW else { throw error(db, "read InstallJob") }
        return decode(statement)
    }

    public func unfinishedJobs() async throws -> [InstallJob] {
        let db = try requireDatabase()
        let statement = try prepare(db, "SELECT job_id,operation,state,revision,created_at,updated_at,last_failure_code FROM install_jobs WHERE state NOT IN ('completed','rejected','unsupported','failed','failedRolledBack') ORDER BY created_at;")
        defer { sqlite3_finalize(statement) }
        var jobs: [InstallJob] = []
        while true {
            let result = sqlite3_step(statement)
            if result == SQLITE_DONE { break }
            guard result == SQLITE_ROW else { throw error(db, "list unfinished InstallJobs") }
            jobs.append(decode(statement))
        }
        return jobs
    }

    public func recentJobs(limit: Int) async throws -> [InstallJob] {
        let db = try requireDatabase()
        let statement = try prepare(db, "SELECT job_id,operation,state,revision,created_at,updated_at,last_failure_code FROM install_jobs ORDER BY created_at DESC LIMIT ?;")
        defer { sqlite3_finalize(statement) }; sqlite3_bind_int(statement, 1, Int32(max(1, min(limit, 500))))
        var jobs: [InstallJob] = []
        while true {
            let result = sqlite3_step(statement); if result == SQLITE_DONE { break }
            guard result == SQLITE_ROW else { throw error(db, "list recent InstallJobs") }
            jobs.append(decode(statement))
        }
        return jobs
    }

    public func saveDPKGIntent(_ intent: DPKGExecutionIntent) async throws {
        let db = try requireDatabase()
        guard try load(id: intent.jobID, database: db) != nil else { throw SQLiteInstallJobRepositoryError.notFound(intent.jobID.rawValue) }
        let encoder = PropertyListEncoder(); encoder.outputFormat = .binary
        let payload = try encoder.encode(intent)
        let statement = try prepare(db, "INSERT INTO dpkg_execution_intents(job_id,payload,phase,updated_at) VALUES(?,?,?,?);")
        defer { sqlite3_finalize(statement) }
        bind(intent.jobID.rawValue, to: statement, at: 1)
        _ = payload.withUnsafeBytes { bytes in sqlite3_bind_blob(statement, 2, bytes.baseAddress, Int32(bytes.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
        bind(intent.phase.rawValue, to: statement, at: 3); sqlite3_bind_double(statement, 4, intent.updatedAt.timeIntervalSince1970)
        try stepDone(db, statement)
    }

    public func updateDPKGIntent(_ intent: DPKGExecutionIntent) async throws {
        let db = try requireDatabase(); let encoder = PropertyListEncoder(); encoder.outputFormat = .binary
        let payload = try encoder.encode(intent)
        let statement = try prepare(db, "UPDATE dpkg_execution_intents SET payload=?,phase=?,updated_at=? WHERE job_id=?;")
        defer { sqlite3_finalize(statement) }
        _ = payload.withUnsafeBytes { bytes in sqlite3_bind_blob(statement, 1, bytes.baseAddress, Int32(bytes.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
        bind(intent.phase.rawValue, to: statement, at: 2); sqlite3_bind_double(statement, 3, intent.updatedAt.timeIntervalSince1970); bind(intent.jobID.rawValue, to: statement, at: 4)
        try stepDone(db, statement); guard sqlite3_changes(db) == 1 else { throw SQLiteInstallJobRepositoryError.notFound(intent.jobID.rawValue) }
    }

    public func dpkgIntent(jobID: InstallJobID) async throws -> DPKGExecutionIntent? {
        let db = try requireDatabase(); let statement = try prepare(db, "SELECT payload FROM dpkg_execution_intents WHERE job_id=?;")
        defer { sqlite3_finalize(statement) }; bind(jobID.rawValue, to: statement, at: 1)
        let result = sqlite3_step(statement); if result == SQLITE_DONE { return nil }; guard result == SQLITE_ROW, let bytes = sqlite3_column_blob(statement, 0) else { throw error(db, "read DPKG intent") }
        let data = Data(bytes: bytes, count: Int(sqlite3_column_bytes(statement, 0))); return try PropertyListDecoder().decode(DPKGExecutionIntent.self, from: data)
    }

    public func recoverableDPKGIntents() async throws -> [DPKGExecutionIntent] {
        let db = try requireDatabase(); let statement = try prepare(db, "SELECT payload FROM dpkg_execution_intents WHERE phase NOT IN ('committed','rolledBack') ORDER BY updated_at;")
        defer { sqlite3_finalize(statement) }; var values: [DPKGExecutionIntent] = []
        while true { let result = sqlite3_step(statement); if result == SQLITE_DONE { break }; guard result == SQLITE_ROW, let bytes = sqlite3_column_blob(statement, 0) else { throw error(db, "list DPKG intents") }; let data = Data(bytes: bytes, count: Int(sqlite3_column_bytes(statement, 0))); values.append(try PropertyListDecoder().decode(DPKGExecutionIntent.self, from: data)) }
        return values
    }

    private func requireDatabase() throws -> OpaquePointer {
        guard let database else { throw SQLiteInstallJobRepositoryError.closed }
        return database
    }
    private func prepare(_ db: OpaquePointer, _ sql: String) throws -> OpaquePointer {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw error(db, "prepare SQL") }
        return statement
    }
    private func stepDone(_ db: OpaquePointer, _ statement: OpaquePointer) throws {
        guard sqlite3_step(statement) == SQLITE_DONE else { throw error(db, "execute SQL") }
    }
    private func bind(_ value: String?, to statement: OpaquePointer, at index: Int32) {
        guard let value else { sqlite3_bind_null(statement, index); return }
        _ = value.withCString { pointer in sqlite3_bind_text(statement, index, pointer, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
    }
    private func decode(_ statement: OpaquePointer) -> InstallJob {
        let id = text(statement, 0) ?? UUID().uuidString
        let operation = InstallJobOperation(rawValue: text(statement, 1) ?? "importPackage") ?? .importPackage
        let state = InstallJobState(rawValue: text(statement, 2) ?? "accepted") ?? .accepted
        let revision = sqlite3_column_int64(statement, 3)
        let created = Date(timeIntervalSince1970: sqlite3_column_double(statement, 4))
        let updated = Date(timeIntervalSince1970: sqlite3_column_double(statement, 5))
        var job = InstallJob(id: InstallJobID(id), operation: operation, now: created)
        job.state = state; job.revision = revision; job.updatedAt = updated; job.lastFailureCode = text(statement, 6)
        return job
    }
    private func text(_ statement: OpaquePointer, _ column: Int32) -> String? {
        guard let value = sqlite3_column_text(statement, column) else { return nil }
        return String(cString: value)
    }
    private func error(_ db: OpaquePointer, _ operation: String) -> SQLiteInstallJobRepositoryError {
        .sql(operation: operation, message: String(cString: sqlite3_errmsg(db)))
    }
    private static func execute(_ db: OpaquePointer, _ sql: String) throws {
        var message: UnsafeMutablePointer<CChar>?
        let result = sqlite3_exec(db, sql, nil, nil, &message)
        guard result == SQLITE_OK else {
            let detail = message.map { String(cString: $0) } ?? String(cString: sqlite3_errmsg(db))
            sqlite3_free(message)
            throw SQLiteInstallJobRepositoryError.sql(operation: "execute schema/transaction", message: detail)
        }
    }
}

public enum SQLiteInstallJobRepositoryError: Error, Equatable {
    case open(String), sql(operation: String, message: String), notFound(String)
    case revisionConflict(expected: Int64, actual: Int64), invalidE2Evidence, closed
}
