import Foundation
import CSQLite

public actor SQLiteRepositoryCatalogRepository: RepositoryCatalogRepository {
    private var db: OpaquePointer?
    public init(databaseURL: URL) throws {
        try FileManager.default.createDirectory(at: databaseURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        guard sqlite3_open_v2(databaseURL.path, &db, SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK,
              let db else { throw RepositoryCatalogPersistenceError.open }
        sqlite3_busy_timeout(db, 5000)
        try Self.exec(db, """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS e9_schema_migrations(
          version INTEGER PRIMARY KEY, applied_at REAL NOT NULL
        );
        INSERT OR IGNORE INTO e9_schema_migrations(version, applied_at) VALUES(1, strftime('%s','now'));
        INSERT OR IGNORE INTO e9_schema_migrations(version, applied_at) VALUES(2, strftime('%s','now'));
        INSERT OR IGNORE INTO e9_schema_migrations(version, applied_at) VALUES(7, strftime('%s','now'));
        CREATE TABLE IF NOT EXISTS e9_repositories(
          repository_id TEXT PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL,
          distribution TEXT NOT NULL DEFAULT '', components TEXT NOT NULL DEFAULT 'main',
          enabled INTEGER NOT NULL, trusted_keyring_path TEXT, trusted_key_fingerprint TEXT, last_refresh REAL,
          refresh_state TEXT NOT NULL, last_error TEXT, keyring_sha256 TEXT, verified_release_sha256 TEXT, verified_index_path TEXT, verified_release_fields_json TEXT, verified_signer_fingerprint TEXT, refresh_generation INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS e9_repository_packages(
          repository_id TEXT NOT NULL, package_id TEXT NOT NULL, version TEXT NOT NULL,
          architecture TEXT NOT NULL, name TEXT, section TEXT, maintainer TEXT, author TEXT,
          description TEXT, filename TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
          depends TEXT, homepage TEXT, icon TEXT, installed_size INTEGER, source_url TEXT NOT NULL,
          trust TEXT NOT NULL DEFAULT 'unknown',
          PRIMARY KEY(repository_id, package_id, version, architecture),
          FOREIGN KEY(repository_id) REFERENCES e9_repositories(repository_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS e9_packages_by_identity ON e9_repository_packages(package_id);
        CREATE TABLE IF NOT EXISTS e9_association_refresh_state(
          singleton INTEGER PRIMARY KEY CHECK(singleton=1),
          inventory_scan_id TEXT NOT NULL,
          inventory_revision INTEGER NOT NULL DEFAULT 0,
          updated_at REAL NOT NULL
        );
        """)
        try Self.ensureColumn(db, table: "e9_repositories", column: "distribution", definition: "TEXT NOT NULL DEFAULT ''")
        try Self.ensureColumn(db, table: "e9_repositories", column: "components", definition: "TEXT NOT NULL DEFAULT 'main'")
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            try Self.ensureColumn(db, table: "e9_repositories", column: "trusted_key_fingerprint", definition: "TEXT")
            try Self.ensureColumn(db, table: "e9_repositories", column: "verified_release_fields_json", definition: "TEXT")
            try Self.ensureColumn(db, table: "e9_repositories", column: "verified_signer_fingerprint", definition: "TEXT")
            try Self.exec(db, "INSERT OR IGNORE INTO e9_schema_migrations(version, applied_at) VALUES(6, strftime('%s','now')); COMMIT;")
        } catch {
            try? Self.exec(db, "ROLLBACK;")
            throw error
        }
        try Self.ensureColumn(db, table: "e9_repositories", column: "keyring_sha256", definition: "TEXT")
        try Self.ensureColumn(db, table: "e9_repositories", column: "verified_release_sha256", definition: "TEXT")
        try Self.ensureColumn(db, table: "e9_repositories", column: "verified_index_path", definition: "TEXT")
        try Self.ensureColumn(db, table: "e9_repositories", column: "refresh_generation", definition: "INTEGER NOT NULL DEFAULT 0")
        try Self.ensureColumn(db, table: "e9_association_refresh_state", column: "inventory_revision", definition: "INTEGER NOT NULL DEFAULT 0")
        try Self.exec(db, "UPDATE e9_repositories SET refresh_state='interrupted', last_error='上次刷新未完成，需重新刷新。' WHERE refresh_state='refreshing';")
        try Self.ensureColumn(db, table: "e9_repository_packages", column: "icon", definition: "TEXT")
        try Self.ensureColumn(db, table: "e9_repository_packages", column: "installed_size", definition: "INTEGER")
        try Self.ensureColumn(db, table: "e9_repository_packages", column: "trust", definition: "TEXT NOT NULL DEFAULT 'unknown'")
        try Self.exec(db, "INSERT OR IGNORE INTO e9_schema_migrations(version, applied_at) VALUES(5, strftime('%s','now'));")
        try Self.exec(db, "INSERT OR IGNORE INTO e9_schema_migrations(version, applied_at) VALUES(3, strftime('%s','now'));")
        // Build34: retain component provenance in remote identity. Legacy rows are
        // preserved under an explicit unknown component rather than silently assigned.
        try Self.migrateRemotePackageComponentIdentity(db)
        // The component-identity migration rebuilds the package table and therefore drops
        // table-bound triggers. Reinstall the dirty-outbox triggers after every schema migration.
        try Self.installCatalogDirtyTracking(db)
        // Build28 did not persist keyring identity. Its previously verified snapshots
        // cannot be bound to the current trust root, so fail closed during migration.
        try Self.exec(db, """
        DELETE FROM e9_repository_packages
        WHERE repository_id IN (SELECT repository_id FROM e9_repositories
          WHERE trusted_keyring_path IS NOT NULL AND (keyring_sha256 IS NULL OR trusted_key_fingerprint IS NULL) AND refresh_state='verified');
        UPDATE e9_repositories SET last_refresh=NULL, refresh_state='never', last_error=NULL,
          verified_release_sha256=NULL, verified_index_path=NULL, verified_release_fields_json=NULL, verified_signer_fingerprint=NULL
        WHERE trusted_keyring_path IS NOT NULL AND (keyring_sha256 IS NULL OR trusted_key_fingerprint IS NULL) AND refresh_state='verified';
        """)
    }
    deinit { if let db { sqlite3_close(db) } }

    public func repositories() async throws -> [RepositoryRecord] {
        let statement = try prepare("SELECT repository_id,name,base_url,distribution,components,enabled,trusted_keyring_path,trusted_key_fingerprint,last_refresh,refresh_state,last_error,keyring_sha256,verified_release_sha256,verified_index_path,verified_release_fields_json,verified_signer_fingerprint FROM e9_repositories ORDER BY name COLLATE NOCASE")
        defer { sqlite3_finalize(statement) }
        var values: [RepositoryRecord] = []
        while sqlite3_step(statement) == SQLITE_ROW {
            guard let id = UUID(uuidString: Self.string(statement, 0)) else { continue }
            values.append(.init(id: id, name: Self.string(statement, 1), baseURL: Self.string(statement, 2),
                distribution: Self.string(statement, 3), components: Self.string(statement, 4).split(separator: ",").map(String.init),
                isEnabled: sqlite3_column_int(statement, 5) != 0,
                trustedKeyringPath: Self.optionalString(statement, 6), trustedKeyFingerprint: Self.optionalString(statement, 7),
                lastRefresh: sqlite3_column_type(statement, 8) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: sqlite3_column_double(statement, 8)),
                refreshState: Self.string(statement, 9), lastError: Self.optionalString(statement, 10),
                keyringSHA256: Self.optionalString(statement, 11), verifiedReleaseSHA256: Self.optionalString(statement, 12), verifiedIndexPath: Self.optionalString(statement, 13), verifiedReleaseFields: Self.optionalString(statement, 14).flatMap { Data($0.utf8) }.flatMap { try? JSONDecoder().decode([String: String].self, from: $0) }, verifiedSignerFingerprint: Self.optionalString(statement, 15)))
        }
        return values
    }

    public func upsert(_ repository: RepositoryRecord) async throws {
        let statement = try prepare("""
        INSERT INTO e9_repositories(repository_id,name,base_url,distribution,components,enabled,trusted_keyring_path,trusted_key_fingerprint,last_refresh,refresh_state,last_error,keyring_sha256,verified_release_sha256,verified_index_path,verified_release_fields_json,verified_signer_fingerprint)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(repository_id) DO UPDATE SET
        name=excluded.name,base_url=excluded.base_url,distribution=excluded.distribution,components=excluded.components,enabled=excluded.enabled,
        trusted_keyring_path=excluded.trusted_keyring_path,trusted_key_fingerprint=excluded.trusted_key_fingerprint,last_refresh=excluded.last_refresh,
        refresh_state=excluded.refresh_state,last_error=excluded.last_error,keyring_sha256=excluded.keyring_sha256,
        verified_release_sha256=excluded.verified_release_sha256,verified_index_path=excluded.verified_index_path,verified_release_fields_json=excluded.verified_release_fields_json,verified_signer_fingerprint=excluded.verified_signer_fingerprint,
        refresh_generation=e9_repositories.refresh_generation+1
        """)
        defer { sqlite3_finalize(statement) }
        Self.bind(repository.id.uuidString, statement, 1); Self.bind(repository.name, statement, 2)
        Self.bind(repository.baseURL, statement, 3); Self.bind(repository.distribution, statement, 4)
        Self.bind(repository.components.joined(separator: ","), statement, 5); sqlite3_bind_int(statement, 6, repository.isEnabled ? 1 : 0)
        Self.bind(repository.trustedKeyringPath, statement, 7); Self.bind(repository.trustedKeyFingerprint?.uppercased(), statement, 8)
        if let date = repository.lastRefresh { sqlite3_bind_double(statement, 9, date.timeIntervalSince1970) } else { sqlite3_bind_null(statement, 9) }
        Self.bind(repository.refreshState, statement, 10); Self.bind(repository.lastError, statement, 11)
        Self.bind(repository.keyringSHA256, statement, 12); Self.bind(repository.verifiedReleaseSHA256, statement, 13); Self.bind(repository.verifiedIndexPath, statement, 14); Self.bind(Self.encodeReleaseFields(repository.verifiedReleaseFields), statement, 15); Self.bind(repository.verifiedSignerFingerprint?.uppercased(), statement, 16)
        try stepDone(statement)
    }

    public func remove(identifier: UUID) async throws {
        let statement = try prepare("DELETE FROM e9_repositories WHERE repository_id=?")
        defer { sqlite3_finalize(statement) }; Self.bind(identifier.uuidString, statement, 1); try stepDone(statement)
    }

    public func replacePackages(repositoryID: UUID, records: [RepositoryPackageRecord]) async throws {
        guard records.allSatisfy({ $0.repositoryID == repositoryID }) else { throw RepositoryCatalogPersistenceError.identityMismatch }
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let delete = try prepare("DELETE FROM e9_repository_packages WHERE repository_id=?")
            Self.bind(repositoryID.uuidString, delete, 1); try stepDone(delete); sqlite3_finalize(delete)
            let insert = try prepare("""
            INSERT INTO e9_repository_packages(repository_id,component,package_id,version,architecture,name,section,maintainer,author,
            description,filename,size,sha256,depends,homepage,icon,installed_size,source_url,trust) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """)
            defer { sqlite3_finalize(insert) }
            for item in records {
                sqlite3_reset(insert); sqlite3_clear_bindings(insert)
                Self.bind(repositoryID.uuidString, insert, 1); Self.bind(item.component, insert, 2); Self.bind(item.packageIdentifier, insert, 3)
                Self.bind(item.version, insert, 4); Self.bind(item.architecture, insert, 5); Self.bind(item.name, insert, 6)
                Self.bind(item.section, insert, 7); Self.bind(item.maintainer, insert, 8); Self.bind(item.author, insert, 9)
                Self.bind(item.description, insert, 10); Self.bind(item.filename, insert, 11)
                sqlite3_bind_int64(insert, 12, item.size); Self.bind(item.sha256, insert, 13)
                Self.bind(item.depends, insert, 14); Self.bind(item.homepage, insert, 15); Self.bind(item.icon, insert, 16)
                if let installedSize = item.installedSize { sqlite3_bind_int64(insert, 17, installedSize) } else { sqlite3_bind_null(insert, 17) }
                Self.bind(item.sourceURL.absoluteString, insert, 18); Self.bind(item.trust.rawValue, insert, 19)
                try stepDone(insert)
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    /// Starts a refresh epoch. A newer refresh or any repository mutation supersedes older in-flight work.
    public func beginRefresh(repositoryID: UUID) async throws -> Int64 {
        let statement = try prepare("UPDATE e9_repositories SET refresh_generation=refresh_generation+1,refresh_state='refreshing',last_error=NULL WHERE repository_id=? AND enabled=1")
        defer { sqlite3_finalize(statement) }
        Self.bind(repositoryID.uuidString, statement, 1)
        try stepDone(statement)
        guard sqlite3_changes(db) == 1 else { throw RepositoryCatalogPersistenceError.refreshUnavailable }
        let query = try prepare("SELECT refresh_generation FROM e9_repositories WHERE repository_id=?")
        defer { sqlite3_finalize(query) }
        Self.bind(repositoryID.uuidString, query, 1)
        guard sqlite3_step(query) == SQLITE_ROW else { throw RepositoryCatalogPersistenceError.open }
        return sqlite3_column_int64(query, 0)
    }

    /// Commits only if this refresh still owns the current generation. The guard and snapshot
    /// replacement happen in one IMMEDIATE transaction, preventing stale network tasks from
    /// overwriting a newer refresh or edited trust configuration.
    public func commitVerifiedRefresh(repository: RepositoryRecord, records: [RepositoryPackageRecord], expectedGeneration: Int64) async throws {
        guard records.allSatisfy({ $0.repositoryID == repository.id }) else { throw RepositoryCatalogPersistenceError.identityMismatch }
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let guardUpdate = try prepare("UPDATE e9_repositories SET last_refresh=?,refresh_state=?,last_error=?,keyring_sha256=?,verified_release_sha256=?,verified_index_path=?,verified_release_fields_json=?,verified_signer_fingerprint=? WHERE repository_id=? AND refresh_generation=? AND enabled=1")
            sqlite3_bind_double(guardUpdate, 1, repository.lastRefresh?.timeIntervalSince1970 ?? Date().timeIntervalSince1970)
            Self.bind(repository.refreshState, guardUpdate, 2); Self.bind(repository.lastError, guardUpdate, 3)
            Self.bind(repository.keyringSHA256, guardUpdate, 4); Self.bind(repository.verifiedReleaseSHA256, guardUpdate, 5)
            Self.bind(repository.verifiedIndexPath, guardUpdate, 6); Self.bind(Self.encodeReleaseFields(repository.verifiedReleaseFields), guardUpdate, 7); Self.bind(repository.verifiedSignerFingerprint?.uppercased(), guardUpdate, 8); Self.bind(repository.id.uuidString, guardUpdate, 9)
            sqlite3_bind_int64(guardUpdate, 10, expectedGeneration)
            try stepDone(guardUpdate); sqlite3_finalize(guardUpdate)
            guard sqlite3_changes(db) == 1 else { throw RepositoryCatalogPersistenceError.staleRefresh }
            guard repository.refreshState == "verified",
                  let pinned = repository.trustedKeyFingerprint?.uppercased(),
                  let signer = repository.verifiedSignerFingerprint?.uppercased(), signer == pinned,
                  let keyringDigest = repository.keyringSHA256, keyringDigest.range(of: "^[a-fA-F0-9]{64}$", options: .regularExpression) != nil,
                  let releaseDigest = repository.verifiedReleaseSHA256, releaseDigest.range(of: "^[a-fA-F0-9]{64}$", options: .regularExpression) != nil,
                  let indexPath = repository.verifiedIndexPath, !indexPath.isEmpty,
                  records.allSatisfy({ $0.trust == .authenticated }) else {
                throw RepositoryCatalogPersistenceError.invalidVerificationEvidence
            }
            let delete = try prepare("DELETE FROM e9_repository_packages WHERE repository_id=?")
            Self.bind(repository.id.uuidString, delete, 1); try stepDone(delete); sqlite3_finalize(delete)
            let insert = try prepare("INSERT INTO e9_repository_packages(repository_id,component,package_id,version,architecture,name,section,maintainer,author,description,filename,size,sha256,depends,homepage,icon,installed_size,source_url,trust) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            defer { sqlite3_finalize(insert) }
            for item in records {
                sqlite3_reset(insert); sqlite3_clear_bindings(insert)
                Self.bind(repository.id.uuidString, insert, 1); Self.bind(item.component, insert, 2); Self.bind(item.packageIdentifier, insert, 3); Self.bind(item.version, insert, 4)
                Self.bind(item.architecture, insert, 5); Self.bind(item.name, insert, 6); Self.bind(item.section, insert, 7)
                Self.bind(item.maintainer, insert, 8); Self.bind(item.author, insert, 9); Self.bind(item.description, insert, 10)
                Self.bind(item.filename, insert, 11); sqlite3_bind_int64(insert, 12, item.size); Self.bind(item.sha256, insert, 13)
                Self.bind(item.depends, insert, 14); Self.bind(item.homepage, insert, 15); Self.bind(item.icon, insert, 16)
                if let value = item.installedSize { sqlite3_bind_int64(insert, 17, value) } else { sqlite3_bind_null(insert, 17) }
                Self.bind(item.sourceURL.absoluteString, insert, 18); Self.bind(item.trust.rawValue, insert, 19); try stepDone(insert)
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func markRefreshFailed(repositoryID: UUID, expectedGeneration: Int64, message: String) async throws {
        let statement = try prepare("UPDATE e9_repositories SET refresh_state='failed',last_error=? WHERE repository_id=? AND refresh_generation=?")
        defer { sqlite3_finalize(statement) }
        Self.bind(message, statement, 1); Self.bind(repositoryID.uuidString, statement, 2); sqlite3_bind_int64(statement, 3, expectedGeneration)
        try stepDone(statement)
    }

    public func invalidateTrust(repository: RepositoryRecord) async throws {
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let delete = try prepare("DELETE FROM e9_repository_packages WHERE repository_id=?")
            Self.bind(repository.id.uuidString, delete, 1); try stepDone(delete); sqlite3_finalize(delete)
            let update = try prepare("UPDATE e9_repositories SET trusted_keyring_path=?,trusted_key_fingerprint=?,keyring_sha256=?,last_refresh=NULL,refresh_state='never',last_error=NULL,verified_release_sha256=NULL,verified_index_path=NULL,verified_release_fields_json=NULL,verified_signer_fingerprint=NULL,refresh_generation=refresh_generation+1 WHERE repository_id=?")
            Self.bind(repository.trustedKeyringPath, update, 1); Self.bind(repository.trustedKeyFingerprint?.uppercased(), update, 2); Self.bind(repository.keyringSHA256, update, 3); Self.bind(repository.id.uuidString, update, 4)
            try stepDone(update); sqlite3_finalize(update); try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func packages(repositoryID: UUID) async throws -> [RepositoryPackageRecord] {
        let statement = try prepare("""
        SELECT package_id,version,architecture,name,section,maintainer,author,description,filename,size,sha256,depends,homepage,icon,installed_size,source_url,component,trust
        FROM e9_repository_packages WHERE repository_id=? ORDER BY package_id,version
        """)
        defer { sqlite3_finalize(statement) }; Self.bind(repositoryID.uuidString, statement, 1)
        let repository = try await repositories().first(where: { $0.id == repositoryID })
        guard let repository else { return [] }
        var records: [RepositoryPackageRecord] = []
        while sqlite3_step(statement) == SQLITE_ROW {
            guard let url = URL(string: Self.string(statement, 15)) else { continue }
            records.append(.init(repositoryID: repositoryID, repositoryName: repository.name,
                packageIdentifier: Self.string(statement, 0), name: Self.optionalString(statement, 3),
                version: Self.string(statement, 1), architecture: Self.string(statement, 2), component: Self.string(statement, 16),
                section: Self.optionalString(statement, 4), maintainer: Self.optionalString(statement, 5),
                author: Self.optionalString(statement, 6), description: Self.optionalString(statement, 7),
                filename: Self.string(statement, 8), size: sqlite3_column_int64(statement, 9),
                sha256: Self.string(statement, 10), depends: Self.optionalString(statement, 11),
                homepage: Self.optionalString(statement, 12), icon: Self.optionalString(statement, 13),
                installedSize: sqlite3_column_type(statement, 14) == SQLITE_NULL ? nil : sqlite3_column_int64(statement, 14), sourceURL: url,
                trust: RepositoryPackageTrust(rawValue: Self.string(statement, 17)) ?? .unknown))
        }
        return records
    }

    private static func installCatalogDirtyTracking(_ db: OpaquePointer) throws {
        try exec(db, """
        CREATE TABLE IF NOT EXISTS e9_catalog_dirty_repositories(
          repository_id TEXT PRIMARY KEY, generation INTEGER NOT NULL, updated_at REAL NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS e9_catalog_dirty_repository_insert AFTER INSERT ON e9_repositories
        BEGIN INSERT INTO e9_catalog_dirty_repositories(repository_id,generation,updated_at)
          VALUES(NEW.repository_id,1,strftime('%s','now'))
          ON CONFLICT(repository_id) DO UPDATE SET generation=generation+1,updated_at=excluded.updated_at; END;
        CREATE TRIGGER IF NOT EXISTS e9_catalog_dirty_repository_delete AFTER DELETE ON e9_repositories
        BEGIN INSERT INTO e9_catalog_dirty_repositories(repository_id,generation,updated_at)
          VALUES(OLD.repository_id,1,strftime('%s','now'))
          ON CONFLICT(repository_id) DO UPDATE SET generation=generation+1,updated_at=excluded.updated_at; END;
        CREATE TRIGGER IF NOT EXISTS e9_catalog_dirty_repository_update
        AFTER UPDATE OF name,base_url,distribution,components,enabled,trusted_keyring_path,trusted_key_fingerprint,
          keyring_sha256,verified_release_sha256,verified_index_path,verified_release_fields_json,verified_signer_fingerprint
        ON e9_repositories
        WHEN OLD.name IS NOT NEW.name OR OLD.base_url IS NOT NEW.base_url OR OLD.distribution IS NOT NEW.distribution
          OR OLD.components IS NOT NEW.components OR OLD.enabled IS NOT NEW.enabled
          OR OLD.trusted_keyring_path IS NOT NEW.trusted_keyring_path OR OLD.trusted_key_fingerprint IS NOT NEW.trusted_key_fingerprint
          OR OLD.keyring_sha256 IS NOT NEW.keyring_sha256 OR OLD.verified_release_sha256 IS NOT NEW.verified_release_sha256
          OR OLD.verified_index_path IS NOT NEW.verified_index_path OR OLD.verified_release_fields_json IS NOT NEW.verified_release_fields_json
          OR OLD.verified_signer_fingerprint IS NOT NEW.verified_signer_fingerprint
        BEGIN INSERT INTO e9_catalog_dirty_repositories(repository_id,generation,updated_at)
          VALUES(NEW.repository_id,1,strftime('%s','now'))
          ON CONFLICT(repository_id) DO UPDATE SET generation=generation+1,updated_at=excluded.updated_at; END;
        CREATE TRIGGER IF NOT EXISTS e9_catalog_dirty_package_insert AFTER INSERT ON e9_repository_packages
        BEGIN INSERT INTO e9_catalog_dirty_repositories(repository_id,generation,updated_at)
          VALUES(NEW.repository_id,1,strftime('%s','now'))
          ON CONFLICT(repository_id) DO UPDATE SET generation=generation+1,updated_at=excluded.updated_at; END;
        CREATE TRIGGER IF NOT EXISTS e9_catalog_dirty_package_delete AFTER DELETE ON e9_repository_packages
        BEGIN INSERT INTO e9_catalog_dirty_repositories(repository_id,generation,updated_at)
          VALUES(OLD.repository_id,1,strftime('%s','now'))
          ON CONFLICT(repository_id) DO UPDATE SET generation=generation+1,updated_at=excluded.updated_at; END;
        """)
    }

    private static func migrateRemotePackageComponentIdentity(_ db: OpaquePointer) throws {
        var check: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT 1 FROM e9_schema_migrations WHERE version=4", -1, &check, nil) == SQLITE_OK,
              let check else { throw RepositoryCatalogPersistenceError.open }
        let alreadyApplied = sqlite3_step(check) == SQLITE_ROW
        sqlite3_finalize(check)
        guard !alreadyApplied else { return }
        try exec(db, "BEGIN IMMEDIATE;")
        do {
            try exec(db, "DROP INDEX IF EXISTS e9_packages_by_identity;")
        try exec(db, """
            ALTER TABLE e9_repository_packages RENAME TO e9_repository_packages_v3;
            CREATE TABLE e9_repository_packages(
              repository_id TEXT NOT NULL, component TEXT NOT NULL DEFAULT 'legacy-unknown',
              package_id TEXT NOT NULL, version TEXT NOT NULL, architecture TEXT NOT NULL,
              name TEXT, section TEXT, maintainer TEXT, author TEXT, description TEXT,
              filename TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
              depends TEXT, homepage TEXT, icon TEXT, installed_size INTEGER, source_url TEXT NOT NULL,
              trust TEXT NOT NULL DEFAULT 'unknown',
              PRIMARY KEY(repository_id, component, package_id, version, architecture),
              FOREIGN KEY(repository_id) REFERENCES e9_repositories(repository_id) ON DELETE CASCADE
            );
            INSERT INTO e9_repository_packages(repository_id,component,package_id,version,architecture,name,section,maintainer,author,description,filename,size,sha256,depends,homepage,icon,installed_size,source_url,trust)
            SELECT repository_id,'legacy-unknown',package_id,version,architecture,name,section,maintainer,author,description,filename,size,sha256,depends,homepage,icon,installed_size,source_url,'unknown' 
            FROM e9_repository_packages_v3;
            DROP TABLE e9_repository_packages_v3;
            CREATE INDEX IF NOT EXISTS e9_packages_by_identity ON e9_repository_packages(package_id,architecture);
            INSERT OR IGNORE INTO e9_schema_migrations(version, applied_at) VALUES(4, strftime('%s','now'));
            """)
            try exec(db, "COMMIT;")
        } catch {
            try? exec(db, "ROLLBACK;")
            throw error
        }
    }

    private static func encodeReleaseFields(_ fields: [String: String]?) -> String? {
        guard let fields, let data = try? JSONEncoder().encode(fields) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func ensureColumn(_ db: OpaquePointer, table: String, column: String, definition: String) throws {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(\(table))", -1, &statement, nil) == SQLITE_OK, let statement else {
            throw RepositoryCatalogPersistenceError.open
        }
        defer { sqlite3_finalize(statement) }
        var found = false
        while sqlite3_step(statement) == SQLITE_ROW {
            if String(cString: sqlite3_column_text(statement, 1)) == column { found = true; break }
        }
        if !found { try exec(db, "ALTER TABLE \(table) ADD COLUMN \(column) \(definition)") }
    }

    /// Durable E9-owned outbox. Trigger updates are committed in the same SQLite transaction
    /// as catalog mutations, so a crash cannot lose the need to rebuild local associations.
    /// Durable idempotency key for E9's derived association rebuild. E8 may invoke the
    /// downstream refresh directly after its snapshot commit and the same E8 publication also
    /// queues an E9 invalidation; this marker prevents the recovery pass from rebuilding twice.
    public func lastAssociatedInventoryScanID() async throws -> String? {
        let statement = try prepare("SELECT inventory_scan_id FROM e9_association_refresh_state WHERE singleton=1")
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else { return nil }
        return Self.string(statement, 0)
    }

    public func lastAssociatedInventoryRevision() async throws -> UInt64? {
        let statement = try prepare("SELECT inventory_revision FROM e9_association_refresh_state WHERE singleton=1")
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else { return nil }
        return UInt64(max(0, sqlite3_column_int64(statement, 0)))
    }

    /// The E8 snapshot revision is monotonic within its authoritative stream. A late E9
    /// worker may finish after a newer scan; it must not move the durable checkpoint backwards.
    public func markAssociatedInventoryScanProcessed(scanID: String, revision: UInt64 = 0) async throws {
        guard !scanID.isEmpty, revision <= UInt64(Int64.max) else { throw RepositoryCatalogPersistenceError.identityMismatch }
        let statement = try prepare("""
        INSERT INTO e9_association_refresh_state(singleton,inventory_scan_id,inventory_revision,updated_at)
        VALUES(1,?,?,?)
        ON CONFLICT(singleton) DO UPDATE SET
          inventory_scan_id=excluded.inventory_scan_id,
          inventory_revision=excluded.inventory_revision,
          updated_at=excluded.updated_at
        WHERE excluded.inventory_revision >= e9_association_refresh_state.inventory_revision
        """)
        defer { sqlite3_finalize(statement) }
        Self.bind(scanID, statement, 1)
        sqlite3_bind_int64(statement, 2, sqlite3_int64(revision))
        sqlite3_bind_double(statement, 3, Date().timeIntervalSince1970)
        try stepDone(statement)
    }

    public func pendingCatalogMutationRepositories(limit: Int = 500) async throws -> [(repositoryID: UUID, generation: Int64)] {
        let statement = try prepare("SELECT repository_id,generation FROM e9_catalog_dirty_repositories ORDER BY updated_at,repository_id LIMIT ?")
        defer { sqlite3_finalize(statement) }
        sqlite3_bind_int(statement, 1, Int32(max(1, min(limit, 5000))))
        var result: [(UUID, Int64)] = []
        while sqlite3_step(statement) == SQLITE_ROW {
            guard let id = UUID(uuidString: Self.string(statement, 0)) else { throw RepositoryCatalogPersistenceError.open }
            result.append((id, sqlite3_column_int64(statement, 1)))
        }
        return result
    }

    /// Acknowledge only the generation that was processed. A concurrent catalog mutation
    /// increments generation and therefore remains pending for the next recovery pass.
    public func acknowledgeCatalogMutation(repositoryID: UUID, generation: Int64) async throws {
        let statement = try prepare("DELETE FROM e9_catalog_dirty_repositories WHERE repository_id=? AND generation=?")
        defer { sqlite3_finalize(statement) }
        Self.bind(repositoryID.uuidString, statement, 1); sqlite3_bind_int64(statement, 2, generation)
        try stepDone(statement)
    }

    public func hasPendingCatalogMutations() async throws -> Bool {
        let statement = try prepare("SELECT 1 FROM e9_catalog_dirty_repositories LIMIT 1")
        defer { sqlite3_finalize(statement) }
        return sqlite3_step(statement) == SQLITE_ROW
    }

    private func prepare(_ sql: String) throws -> OpaquePointer {
        guard let db else { throw RepositoryCatalogPersistenceError.open }
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw RepositoryCatalogPersistenceError.statement(String(cString: sqlite3_errmsg(db)))
        }
        return statement
    }
    private func stepDone(_ statement: OpaquePointer) throws {
        guard sqlite3_step(statement) == SQLITE_DONE else {
            throw RepositoryCatalogPersistenceError.statement(db.map { String(cString: sqlite3_errmsg($0)) } ?? "SQLite unavailable")
        }
    }
    private static func exec(_ db: OpaquePointer?, _ sql: String) throws {
        guard let db else { throw RepositoryCatalogPersistenceError.open }
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else {
            throw RepositoryCatalogPersistenceError.statement(String(cString: sqlite3_errmsg(db)))
        }
    }
    private static func bind(_ value: String?, _ statement: OpaquePointer, _ index: Int32) {
        if let value { sqlite3_bind_text(statement, index, value, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
        else { sqlite3_bind_null(statement, index) }
    }
    private static func string(_ statement: OpaquePointer, _ index: Int32) -> String {
        guard let value = sqlite3_column_text(statement, index) else { return "" }; return String(cString: value)
    }
    private static func optionalString(_ statement: OpaquePointer, _ index: Int32) -> String? {
        sqlite3_column_type(statement, index) == SQLITE_NULL ? nil : string(statement, index)
    }
}

public enum RepositoryCatalogPersistenceError: Error, LocalizedError, Equatable {
    case open, identityMismatch, refreshUnavailable, staleRefresh, invalidVerificationEvidence, statement(String)
    public var errorDescription: String? {
        switch self {
        case .open: return "无法打开 E9 软件源数据库。"
        case .identityMismatch: return "软件源索引记录包含不同的软件源身份。"
        case .refreshUnavailable: return "软件源不存在或已停用，不能开始刷新。"
        case .staleRefresh: return "本次刷新已被更新的刷新任务或软件源配置变更取代，未发布旧索引。"
        case .invalidVerificationEvidence: return "索引快照缺少匹配的固定签名者、Keyring/Release 摘要或已认证 Package 记录，拒绝发布。"
        case .statement(let reason): return "E9 SQLite 操作失败：\(reason)"
        }
    }
}
