import Foundation
import CSQLite
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// E6-owned Managed Package authority. This repository intentionally has no dependency on
/// E8 Inventory protocols or tables. E8 receives only a derived inventory projection.
public actor SQLiteE6ManagedPackageRepository: E6ManagedPackageStore, E6ManagedPackageLegacyImporting, E6ManagedPackageTombstoneReading {
    private var db: OpaquePointer?
    private let databaseURL: URL

    public init(databaseURL: URL) throws {
        self.databaseURL = databaseURL.standardizedFileURL
        try FileManager.default.createDirectory(at: databaseURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        var handle: OpaquePointer?
        guard sqlite3_open_v2(databaseURL.path, &handle,
            SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK,
            let handle else {
            if let handle { sqlite3_close(handle) }
            throw SQLiteE6ManagedPackageRepositoryError.open
        }
        db = handle
        sqlite3_busy_timeout(handle, 5_000)
        do {
            try Self.exec(handle, "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")
            try Self.exec(handle, "BEGIN IMMEDIATE;")
            try Self.exec(handle, """
                CREATE TABLE IF NOT EXISTS e6_managed_schema(version INTEGER PRIMARY KEY NOT NULL, applied_at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS e6_managed_packages(
                    package_id TEXT PRIMARY KEY NOT NULL,
                    record_payload BLOB NOT NULL,
                    record_sha256 TEXT NOT NULL CHECK(length(record_sha256)=64),
                    state TEXT NOT NULL,
                    manifest_id TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    installed_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS e6_managed_manifests(
                    package_id TEXT PRIMARY KEY NOT NULL REFERENCES e6_managed_packages(package_id) ON DELETE CASCADE,
                    manifest_id TEXT NOT NULL UNIQUE,
                    payload BLOB NOT NULL,
                    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64)
                );
                CREATE TABLE IF NOT EXISTS e6_managed_receipts(
                    package_id TEXT PRIMARY KEY NOT NULL REFERENCES e6_managed_packages(package_id) ON DELETE CASCADE,
                    receipt_id TEXT NOT NULL UNIQUE,
                    manifest_id TEXT NOT NULL,
                    transaction_id TEXT NOT NULL UNIQUE,
                    verified INTEGER NOT NULL CHECK(verified IN (0,1)),
                    payload BLOB NOT NULL,
                    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64)
                );
                CREATE TABLE IF NOT EXISTS e6_managed_plugin_keys(
                    package_id TEXT NOT NULL REFERENCES e6_managed_packages(package_id) ON DELETE CASCADE,
                    plugin_id TEXT NOT NULL,
                    PRIMARY KEY(package_id, plugin_id), UNIQUE(plugin_id)
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS e6_receipt_artifacts(
                    receipt_id TEXT NOT NULL REFERENCES e6_managed_receipts(receipt_id) ON DELETE CASCADE,
                    destination_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL CHECK(length(sha256)=64),
                    PRIMARY KEY(receipt_id,destination_path)
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS e6_managed_migrations(
                    migration_id TEXT PRIMARY KEY NOT NULL, source_path TEXT NOT NULL,
                    imported_count INTEGER NOT NULL, completed_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS e6_managed_tombstones(
                    package_id TEXT PRIMARY KEY NOT NULL,
                    removed_at REAL NOT NULL,
                    payload BLOB NOT NULL,
                    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64)
                );
                CREATE INDEX IF NOT EXISTS idx_e6_managed_state ON e6_managed_packages(state);
                INSERT OR IGNORE INTO e6_managed_schema(version,applied_at) VALUES(1,strftime('%s','now'));
                COMMIT;
                """)
            _ = chmod(databaseURL.path, mode_t(S_IRUSR | S_IWUSR))
        } catch {
            try? Self.exec(handle, "ROLLBACK;")
            sqlite3_close(handle); db = nil
            throw error
        }
    }

    deinit { if let db { sqlite3_close(db) } }

    public func registerInstalledManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                                receipt: ManagedInstallReceipt) async throws {
        try validate(record, manifest: manifest, receipt: receipt)
        let db = try requireDB()
        let recordData = try encode(record), manifestData = try encode(manifest), receiptData = try encode(receipt)
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let insert = try Self.prepare(db, "INSERT INTO e6_managed_packages(package_id,record_payload,record_sha256,state,manifest_id,receipt_id,installed_at,updated_at) VALUES(?,?,?,?,?,?,?,?);")
            bind(record.managedPackageIdentifier, insert, 1); bind(recordData, insert, 2); bind(SHA256Digest.hex(recordData), insert, 3); bind(record.state.rawValue, insert, 4)
            bind(manifest.manifestIdentifier, insert, 5); bind(receipt.receiptIdentifier, insert, 6)
            sqlite3_bind_double(insert, 7, record.installedAt.timeIntervalSince1970); sqlite3_bind_double(insert, 8, record.updatedAt.timeIntervalSince1970)
            try step(db, insert); sqlite3_finalize(insert)
            let manifestInsert = try Self.prepare(db, "INSERT INTO e6_managed_manifests(package_id,manifest_id,payload,payload_sha256) VALUES(?,?,?,?);")
            bind(record.managedPackageIdentifier, manifestInsert, 1); bind(manifest.manifestIdentifier, manifestInsert, 2); bind(manifestData, manifestInsert, 3); bind(SHA256Digest.hex(manifestData), manifestInsert, 4)
            try step(db, manifestInsert); sqlite3_finalize(manifestInsert)
            let receiptInsert = try Self.prepare(db, "INSERT INTO e6_managed_receipts(package_id,receipt_id,manifest_id,transaction_id,verified,payload,payload_sha256) VALUES(?,?,?,?,1,?,?);")
            bind(record.managedPackageIdentifier, receiptInsert, 1); bind(receipt.receiptIdentifier, receiptInsert, 2)
            bind(receipt.manifestIdentifier, receiptInsert, 3); bind(receipt.transactionIdentifier, receiptInsert, 4); bind(receiptData, receiptInsert, 5); bind(SHA256Digest.hex(receiptData), receiptInsert, 6)
            try step(db, receiptInsert); sqlite3_finalize(receiptInsert)
            for pluginID in record.pluginIdentifiers {
                let key = try Self.prepare(db, "INSERT INTO e6_managed_plugin_keys(package_id,plugin_id) VALUES(?,?);")
                bind(record.managedPackageIdentifier, key, 1); bind(pluginID, key, 2); try step(db, key); sqlite3_finalize(key)
            }
            for (path, digest) in receipt.verifiedArtifactSHA256.sorted(by: { $0.key < $1.key }) {
                let artifact = try Self.prepare(db, "INSERT INTO e6_receipt_artifacts(receipt_id,destination_path,sha256) VALUES(?,?,?);")
                bind(receipt.receiptIdentifier, artifact, 1); bind(path, artifact, 2); bind(digest.lowercased(), artifact, 3)
                try step(db, artifact); sqlite3_finalize(artifact)
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func managedPackages() async throws -> [ManagedPackageRecord] {
        let db = try requireDB(); let query = try Self.prepare(db, "SELECT record_payload,record_sha256,state FROM e6_managed_packages ORDER BY package_id;")
        defer { sqlite3_finalize(query) }
        var result: [ManagedPackageRecord] = []
        while true {
            let rc = sqlite3_step(query); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW else { throw Self.error(db) }
            guard let data = blob(query, 0), let digest = text(query, 1), SHA256Digest.hex(data) == digest else { throw SQLiteE6ManagedPackageRepositoryError.corrupt }
            let record = try JSONDecoder().decode(ManagedPackageRecord.self, from: data)
            let state = ManagedPackageInventoryState(rawValue: text(query, 2) ?? "needsReconciliation") ?? .needsReconciliation
            result.append(copy(record, state: state))
        }
        return result
    }

    public func managedManifest(packageIdentifier: String) async throws -> ManagedPackageManifest? {
        let db = try requireDB(); let query = try Self.prepare(db, "SELECT payload,payload_sha256 FROM e6_managed_manifests WHERE package_id=? LIMIT 1;")
        defer { sqlite3_finalize(query) }; bind(packageIdentifier, query, 1)
        let rc = sqlite3_step(query); if rc == SQLITE_DONE { return nil }; guard rc == SQLITE_ROW, let data = blob(query, 0), let digest = text(query, 1), SHA256Digest.hex(data) == digest else { throw SQLiteE6ManagedPackageRepositoryError.corrupt }
        return try JSONDecoder().decode(ManagedPackageManifest.self, from: data)
    }

    public func managedInstallReceipt(packageIdentifier: String) async throws -> ManagedInstallReceipt? {
        let db = try requireDB(); let query = try Self.prepare(db, "SELECT payload,payload_sha256 FROM e6_managed_receipts WHERE package_id=? AND verified=1 LIMIT 1;")
        defer { sqlite3_finalize(query) }; bind(packageIdentifier, query, 1)
        let rc = sqlite3_step(query); if rc == SQLITE_DONE { return nil }; guard rc == SQLITE_ROW, let data = blob(query, 0), let digest = text(query, 1), SHA256Digest.hex(data) == digest else { throw SQLiteE6ManagedPackageRepositoryError.corrupt }
        let receipt = try JSONDecoder().decode(ManagedInstallReceipt.self, from: data)
        let artifacts = try Self.prepare(db, "SELECT destination_path,sha256 FROM e6_receipt_artifacts WHERE receipt_id=? ORDER BY destination_path;")
        defer { sqlite3_finalize(artifacts) }; bind(receipt.receiptIdentifier, artifacts, 1)
        var hashes: [String:String] = [:]
        while true { let stepRC = sqlite3_step(artifacts); if stepRC == SQLITE_DONE { break }; guard stepRC == SQLITE_ROW, let path = text(artifacts, 0), let digest = text(artifacts, 1) else { throw SQLiteE6ManagedPackageRepositoryError.corrupt }; hashes[path] = digest }
        guard hashes == receipt.verifiedArtifactSHA256 else { throw SQLiteE6ManagedPackageRepositoryError.corrupt }
        return receipt
    }

    public func replaceManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                       receipt: ManagedInstallReceipt, expectedPreviousReceiptIdentifier: String) async throws {
        try validate(record, manifest: manifest, receipt: receipt)
        let db = try requireDB()
        let current = try Self.prepare(db, "SELECT receipt_id FROM e6_managed_packages WHERE package_id=? AND state='installed' LIMIT 1;")
        bind(record.managedPackageIdentifier, current, 1); let rc = sqlite3_step(current); let previous = rc == SQLITE_ROW ? text(current, 0) : nil; sqlite3_finalize(current)
        guard previous == expectedPreviousReceiptIdentifier else { throw ManagedPackageLifecycleStoreError.receiptUnavailable }
        let existing = try Self.prepare(db, "SELECT plugin_id FROM e6_managed_plugin_keys WHERE package_id=? ORDER BY plugin_id;")
        bind(record.managedPackageIdentifier, existing, 1); var ids: [String] = []
        while sqlite3_step(existing) == SQLITE_ROW { if let id = text(existing, 0) { ids.append(id) } }; sqlite3_finalize(existing)
        guard ids == record.pluginIdentifiers.sorted() else { throw ManagedPackageRegistrationError.invalidIdentity }
        let recordData = try encode(record), manifestData = try encode(manifest), receiptData = try encode(receipt)
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let update = try Self.prepare(db, "UPDATE e6_managed_packages SET record_payload=?,record_sha256=?,state=?,manifest_id=?,receipt_id=?,updated_at=? WHERE package_id=? AND receipt_id=?;")
            bind(recordData, update, 1); bind(SHA256Digest.hex(recordData), update, 2); bind(record.state.rawValue, update, 3); bind(manifest.manifestIdentifier, update, 4); bind(receipt.receiptIdentifier, update, 5)
            sqlite3_bind_double(update, 6, record.updatedAt.timeIntervalSince1970); bind(record.managedPackageIdentifier, update, 7); bind(expectedPreviousReceiptIdentifier, update, 8)
            try step(db, update); let changes = sqlite3_changes(db); sqlite3_finalize(update)
            guard changes == 1 else { throw ManagedPackageLifecycleStoreError.receiptUnavailable }
            let deleteArtifacts = try Self.prepare(db, "DELETE FROM e6_receipt_artifacts WHERE receipt_id=?;")
            bind(expectedPreviousReceiptIdentifier, deleteArtifacts, 1); try step(db, deleteArtifacts); sqlite3_finalize(deleteArtifacts)
            let deleteReceipt = try Self.prepare(db, "DELETE FROM e6_managed_receipts WHERE package_id=?;")
            bind(record.managedPackageIdentifier, deleteReceipt, 1); try step(db, deleteReceipt); sqlite3_finalize(deleteReceipt)
            let manifestUpdate = try Self.prepare(db, "UPDATE e6_managed_manifests SET manifest_id=?,payload=?,payload_sha256=? WHERE package_id=?;")
            bind(manifest.manifestIdentifier, manifestUpdate, 1); bind(manifestData, manifestUpdate, 2); bind(SHA256Digest.hex(manifestData), manifestUpdate, 3); bind(record.managedPackageIdentifier, manifestUpdate, 4)
            try step(db, manifestUpdate); sqlite3_finalize(manifestUpdate)
            let receiptInsert = try Self.prepare(db, "INSERT INTO e6_managed_receipts(package_id,receipt_id,manifest_id,transaction_id,verified,payload,payload_sha256) VALUES(?,?,?,?,1,?,?);")
            bind(record.managedPackageIdentifier, receiptInsert, 1); bind(receipt.receiptIdentifier, receiptInsert, 2); bind(receipt.manifestIdentifier, receiptInsert, 3)
            bind(receipt.transactionIdentifier, receiptInsert, 4); bind(receiptData, receiptInsert, 5); bind(SHA256Digest.hex(receiptData), receiptInsert, 6); try step(db, receiptInsert); sqlite3_finalize(receiptInsert)
            for (path,digest) in receipt.verifiedArtifactSHA256 {
                let artifact = try Self.prepare(db, "INSERT INTO e6_receipt_artifacts(receipt_id,destination_path,sha256) VALUES(?,?,?);")
                bind(receipt.receiptIdentifier, artifact, 1); bind(path, artifact, 2); bind(digest, artifact, 3); try step(db, artifact); sqlite3_finalize(artifact)
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func removeManagedPackage(packageIdentifier: String) async throws {
        let db = try requireDB()
        let current = try Self.prepare(db, "SELECT record_payload,record_sha256 FROM e6_managed_packages WHERE package_id=? LIMIT 1;")
        bind(packageIdentifier, current, 1)
        guard sqlite3_step(current) == SQLITE_ROW, let payload = blob(current, 0),
              let digest = text(current, 1), SHA256Digest.hex(payload) == digest else {
            sqlite3_finalize(current); throw ManagedPackageLifecycleStoreError.packageNotFound
        }
        sqlite3_finalize(current)
        let record = try JSONDecoder().decode(ManagedPackageRecord.self, from: payload)
        let tombstone = copy(record, state: .uninstalled)
        let tombstonePayload = try encode(tombstone)
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let save = try Self.prepare(db, "INSERT INTO e6_managed_tombstones(package_id,removed_at,payload,payload_sha256) VALUES(?,?,?,?) ON CONFLICT(package_id) DO UPDATE SET removed_at=excluded.removed_at,payload=excluded.payload,payload_sha256=excluded.payload_sha256;")
            bind(packageIdentifier, save, 1); sqlite3_bind_double(save, 2, tombstone.updatedAt.timeIntervalSince1970)
            bind(tombstonePayload, save, 3); bind(SHA256Digest.hex(tombstonePayload), save, 4)
            try step(db, save); sqlite3_finalize(save)
            let statement = try Self.prepare(db, "DELETE FROM e6_managed_packages WHERE package_id=?;")
            bind(packageIdentifier, statement, 1); try step(db, statement); let changes = sqlite3_changes(db); sqlite3_finalize(statement)
            guard changes == 1 else { throw ManagedPackageLifecycleStoreError.packageNotFound }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func managedPackageTombstones() async throws -> [ManagedPackageRecord] {
        let db = try requireDB()
        let query = try Self.prepare(db, "SELECT payload,payload_sha256 FROM e6_managed_tombstones ORDER BY removed_at;")
        defer { sqlite3_finalize(query) }
        var result: [ManagedPackageRecord] = []
        while true {
            let rc = sqlite3_step(query); if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW, let payload = blob(query, 0), let digest = text(query, 1),
                  SHA256Digest.hex(payload) == digest else { throw SQLiteE6ManagedPackageRepositoryError.corrupt }
            result.append(try JSONDecoder().decode(ManagedPackageRecord.self, from: payload))
        }
        return result
    }

    public func reconcileManagedPackages() async throws -> ManagedPackageReconciliationReport {
        let packages = try await managedPackages()
        var installed = 0, modified = 0, missing = 0, needs = 0
        var warnings: [String] = []
        for package in packages {
            guard let manifest = try await managedManifest(packageIdentifier: package.managedPackageIdentifier),
                  let receipt = try await managedInstallReceipt(packageIdentifier: package.managedPackageIdentifier),
                  receipt.isDeploymentVerified, receipt.manifestIdentifier == manifest.manifestIdentifier,
                  receipt.receiptIdentifier == package.receiptIdentifier else {
                try setState(package.managedPackageIdentifier, .needsReconciliation); needs += 1
                warnings.append("E6 Manifest/Receipt 关联或完整性异常：\(package.managedPackageIdentifier)"); continue
            }
            let expected = Dictionary(uniqueKeysWithValues: manifest.components.map { ($0.destinationPath, $0.sha256.lowercased()) })
            guard !expected.isEmpty, expected == receipt.verifiedArtifactSHA256 else {
                try setState(package.managedPackageIdentifier, .needsReconciliation); needs += 1
                warnings.append("E6 Manifest 与 Receipt 组件摘要不一致：\(package.managedPackageIdentifier)"); continue
            }
            var missingCount = 0, modifiedCount = 0, unreadable = 0
            for (path,digest) in expected {
                do { guard let data = try DurablePOSIXFile.readInventoryArtifact(URL(fileURLWithPath: path)) else { missingCount += 1; continue }; if SHA256Hasher.hash(data) != digest { modifiedCount += 1 } }
                catch { unreadable += 1 }
            }
            let state: ManagedPackageInventoryState
            if missingCount > 0 { state = .partiallyMissing; missing += 1 }
            else if unreadable > 0 { state = .needsReconciliation; needs += 1; warnings.append("E6 部署组件无法安全核验：\(package.managedPackageIdentifier)") }
            else if modifiedCount > 0 { state = .modified; modified += 1 }
            else { state = .installed; installed += 1 }
            try setState(package.managedPackageIdentifier, state)
        }
        return ManagedPackageReconciliationReport(checkedPackageCount: packages.count, installedCount: installed,
            modifiedCount: modified, partiallyMissingCount: missing, needsReconciliationCount: needs, warnings: warnings)
    }

    /// Imports the currently active Build79/83/84 relational source into the E6-specific schema.
    /// Source data is retained. Each source path is marked only after every imported package commits.
    public func importLegacyStore(at sourceURL: URL) async throws -> Int {
        let db = try requireDB()
        let marker = try Self.prepare(db, "SELECT 1 FROM e6_managed_migrations WHERE migration_id=? LIMIT 1;")
        bind(sourceURL.standardizedFileURL.path, marker, 1); let alreadyDone = sqlite3_step(marker) == SQLITE_ROW; sqlite3_finalize(marker)
        if alreadyDone { return 0 }
        let legacy = try SQLiteInventoryRepository(databaseURL: sourceURL)
        let records = try await legacy.managedPackages()
        var imported = 0
        for record in records {
            let manifest = try await legacy.managedManifest(packageIdentifier: record.managedPackageIdentifier)
            let receipt = try await legacy.managedInstallReceipt(packageIdentifier: record.managedPackageIdentifier)
            try await importLegacyRecord(record, manifest: manifest, receipt: receipt)
            imported += 1
        }
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let insert = try Self.prepare(db, "INSERT INTO e6_managed_migrations(migration_id,source_path,imported_count,completed_at) VALUES(?,?,?,?);")
            bind(sourceURL.standardizedFileURL.path, insert, 1); bind(sourceURL.standardizedFileURL.path, insert, 2)
            sqlite3_bind_int64(insert, 3, Int64(imported)); sqlite3_bind_double(insert, 4, Date().timeIntervalSince1970)
            try step(db, insert); sqlite3_finalize(insert); try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
        return imported
    }

    public func integrityReport() throws -> (integrity: [String], foreignKeys: [String]) {
        let db = try requireDB()
        return (try Self.textRows(db, "PRAGMA integrity_check;"), try Self.textRows(db, "PRAGMA foreign_key_check;"))
    }

    private func importLegacyRecord(_ source: ManagedPackageRecord, manifest: ManagedPackageManifest?, receipt: ManagedInstallReceipt?) async throws {
        let db = try requireDB()
        var record = source
        let isValid = manifest != nil && receipt != nil && receipt!.isDeploymentVerified && receipt!.manifestIdentifier == manifest!.manifestIdentifier
        if !isValid { record = copy(source, state: .needsReconciliation) }
        let recordData = try encode(record)
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let removeExisting = try Self.prepare(db, "DELETE FROM e6_managed_packages WHERE package_id=?;")
            bind(record.managedPackageIdentifier, removeExisting, 1); try step(db, removeExisting); sqlite3_finalize(removeExisting)
            let package = try Self.prepare(db, "INSERT INTO e6_managed_packages(package_id,record_payload,record_sha256,state,manifest_id,receipt_id,installed_at,updated_at) VALUES(?,?,?,?,?,?,?,?);")
            bind(record.managedPackageIdentifier, package, 1); bind(recordData, package, 2); bind(SHA256Digest.hex(recordData), package, 3); bind(record.state.rawValue, package, 4)
            bind(record.manifestIdentifier, package, 5); bind(record.receiptIdentifier, package, 6)
            sqlite3_bind_double(package, 7, record.installedAt.timeIntervalSince1970); sqlite3_bind_double(package, 8, record.updatedAt.timeIntervalSince1970)
            try step(db, package); sqlite3_finalize(package)
            for plugin in record.pluginIdentifiers { let key = try Self.prepare(db, "INSERT OR IGNORE INTO e6_managed_plugin_keys(package_id,plugin_id) VALUES(?,?);"); bind(record.managedPackageIdentifier,key,1); bind(plugin,key,2); try step(db,key); sqlite3_finalize(key) }
            if let manifest { let row = try Self.prepare(db, "INSERT INTO e6_managed_manifests(package_id,manifest_id,payload,payload_sha256) VALUES(?,?,?,?);"); let payload = try encode(manifest); bind(record.managedPackageIdentifier,row,1); bind(manifest.manifestIdentifier,row,2); bind(payload,row,3); bind(SHA256Digest.hex(payload),row,4); try step(db,row); sqlite3_finalize(row) }
            if let receipt {
                let row = try Self.prepare(db, "INSERT INTO e6_managed_receipts(package_id,receipt_id,manifest_id,transaction_id,verified,payload,payload_sha256) VALUES(?,?,?,?,?,?,?);")
                bind(record.managedPackageIdentifier,row,1); bind(receipt.receiptIdentifier,row,2); bind(receipt.manifestIdentifier,row,3); bind(receipt.transactionIdentifier,row,4)
                sqlite3_bind_int(row,5,receipt.isDeploymentVerified ? 1 : 0); let payload = try encode(receipt); bind(payload,row,6); bind(SHA256Digest.hex(payload),row,7); try step(db,row); sqlite3_finalize(row)
                for (path,digest) in receipt.verifiedArtifactSHA256 { let a = try Self.prepare(db,"INSERT OR IGNORE INTO e6_receipt_artifacts(receipt_id,destination_path,sha256) VALUES(?,?,?);"); bind(receipt.receiptIdentifier,a,1); bind(path,a,2); bind(digest,a,3); try step(db,a); sqlite3_finalize(a) }
            }
            try Self.exec(db,"COMMIT;")
        } catch { try? Self.exec(db,"ROLLBACK;"); throw error }
    }

    private func contains(_ id: String) throws -> Bool { let db = try requireDB(); let q = try Self.prepare(db,"SELECT 1 FROM e6_managed_packages WHERE package_id=?"); bind(id,q,1); defer { sqlite3_finalize(q) }; return sqlite3_step(q) == SQLITE_ROW }
    private func setState(_ id: String, _ state: ManagedPackageInventoryState) throws {
        let db = try requireDB(); let q = try Self.prepare(db,"SELECT record_payload,record_sha256 FROM e6_managed_packages WHERE package_id=?"); bind(id,q,1)
        guard sqlite3_step(q) == SQLITE_ROW, let data = blob(q,0), let digest = text(q,1), SHA256Digest.hex(data) == digest else { sqlite3_finalize(q); throw SQLiteE6ManagedPackageRepositoryError.corrupt }; sqlite3_finalize(q)
        let record = try JSONDecoder().decode(ManagedPackageRecord.self,from:data); let updated = copy(record,state:state); let updatedData = try encode(updated)
        let update = try Self.prepare(db,"UPDATE e6_managed_packages SET record_payload=?,record_sha256=?,state=?,updated_at=? WHERE package_id=?")
        bind(updatedData,update,1); bind(SHA256Digest.hex(updatedData),update,2); bind(state.rawValue,update,3); sqlite3_bind_double(update,4,Date().timeIntervalSince1970); bind(id,update,5)
        defer { sqlite3_finalize(update) }; try step(db,update)
    }

    private func validate(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest, receipt: ManagedInstallReceipt) throws {
        guard record.managedPackageIdentifier == manifest.managedPackageIdentifier,
              record.manifestIdentifier == manifest.manifestIdentifier, record.receiptIdentifier == receipt.receiptIdentifier,
              record.pluginIdentifiers == manifest.pluginIdentifiers, record.managedPackageIdentifier.hasPrefix("im.managed."),
              record.state == .installed, !record.pluginIdentifiers.isEmpty, !manifest.components.isEmpty,
              Set(record.pluginIdentifiers).count == record.pluginIdentifiers.count,
              manifest.components.allSatisfy({ record.pluginIdentifiers.contains($0.pluginIdentifier) }),
              Set(manifest.components.map(\.destinationPath)).count == manifest.components.count,
              manifest.associatedBundleIdentifiers.allSatisfy({ $0.contains(".") && !$0.contains("/") }),
              (manifest.pluginIdentityDescriptors.isEmpty || Set(manifest.pluginIdentityDescriptors.map(\.pluginIdentifier)) == Set(manifest.pluginIdentifiers)),
              manifest.pluginIdentityDescriptors.allSatisfy({ $0.source.kind != .repositoryDownload ||
                  ($0.source.repositoryTrust == .authenticated && $0.debianPackageIdentifier?.isEmpty == false && $0.source.debianVersion?.isEmpty == false) }),
              record.inputFormat == manifest.inputFormat, record.originalFileName == manifest.originalFileName,
              record.originalInputSHA256 == manifest.originalInputSHA256,
              record.pluginIdentityDescriptors == manifest.pluginIdentityDescriptors,
              manifest.components.allSatisfy({ component in
                  let source = component.sourceRelativePath.split(separator:"/",omittingEmptySubsequences:false)
                  let destination = component.destinationPath.split(separator:"/",omittingEmptySubsequences:false)
                  return !component.sourceRelativePath.hasPrefix("/") && !source.contains("..") && !component.sourceRelativePath.contains("\\") &&
                    component.destinationPath.hasPrefix("/") && !destination.contains("..") && component.sha256.count == 64 && component.sha256.allSatisfy(\.isHexDigit)
              }) else { throw ManagedPackageRegistrationError.invalidIdentity }
        guard receipt.isDeploymentVerified, receipt.manifestIdentifier == manifest.manifestIdentifier,
              !receipt.transactionIdentifier.isEmpty, let deployment = receipt.deploymentReceipt,
              deployment.transactionID == receipt.transactionIdentifier else { throw ManagedPackageRegistrationError.unverifiedReceipt }
        let expected = Dictionary(uniqueKeysWithValues: manifest.components.map { ($0.destinationPath,$0.sha256.lowercased()) })
        let deployed = Dictionary(uniqueKeysWithValues: deployment.artifacts.map { ($0.destinationPath,$0.installedSHA256.lowercased()) })
        guard expected.count == manifest.components.count, deployment.completedOperationCount == expected.count,
              deployment.artifacts.count == expected.count, deployed == expected, expected == receipt.verifiedArtifactSHA256,
              expected.values.allSatisfy({ $0.count == 64 && $0.allSatisfy(\.isHexDigit) }),
              receipt.identitySnapshotSHA256 == ManagedPluginIdentityDigest.sha256(manifest.pluginIdentityDescriptors) else {
            throw ManagedPackageRegistrationError.artifactMismatch
        }
    }

    private func copy(_ record: ManagedPackageRecord, state: ManagedPackageInventoryState) -> ManagedPackageRecord {
        let updatedAt = record.state == state ? record.updatedAt : max(Date(), record.updatedAt.addingTimeInterval(0.001))
        return ManagedPackageRecord(managedPackageIdentifier: record.managedPackageIdentifier, displayName: record.displayName,
            version: record.version, architecture: record.architecture, description: record.description, author: record.author,
            maintainer: record.maintainer, homepage: record.homepage, iconPath: record.iconPath,
            originalFileName: record.originalFileName, originalInputSHA256: record.originalInputSHA256,
            sourceE1BatchIdentifier: record.sourceE1BatchIdentifier, sourceE1AnalysisDigest: record.sourceE1AnalysisDigest, inputFormat: record.inputFormat, manifestIdentifier: record.manifestIdentifier, receiptIdentifier: record.receiptIdentifier,
            pluginIdentifiers: record.pluginIdentifiers, pluginIdentityDescriptors: record.pluginIdentityDescriptors,
            state: state, installedAt: record.installedAt, updatedAt: updatedAt)
    }
    private func encode<T: Encodable>(_ value: T) throws -> Data { let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]; return try encoder.encode(value) }
    private func requireDB() throws -> OpaquePointer { guard let db else { throw SQLiteE6ManagedPackageRepositoryError.open }; return db }
    private static func exec(_ db: OpaquePointer, _ sql: String) throws { guard sqlite3_exec(db,sql,nil,nil,nil) == SQLITE_OK else { throw error(db) } }
    private static func prepare(_ db: OpaquePointer, _ sql: String) throws -> OpaquePointer { var s: OpaquePointer?; guard sqlite3_prepare_v2(db,sql,-1,&s,nil) == SQLITE_OK, let s else { throw error(db) }; return s }
    private func bind(_ value: String, _ s: OpaquePointer, _ i: Int32) { sqlite3_bind_text(s,i,value,-1,Self.transient) }
    private func bind(_ value: Data, _ s: OpaquePointer, _ i: Int32) { value.withUnsafeBytes { _ = sqlite3_bind_blob(s,i,$0.baseAddress,Int32($0.count),Self.transient) } }
    private func step(_ db: OpaquePointer, _ s: OpaquePointer) throws { guard sqlite3_step(s) == SQLITE_DONE else { throw Self.error(db) } }
    private static func text(_ s: OpaquePointer, _ i: Int32) -> String? { guard let p = sqlite3_column_text(s,i) else { return nil }; return String(cString:p) }
    private func text(_ s: OpaquePointer, _ i: Int32) -> String? { Self.text(s,i) }
    private static func blob(_ s: OpaquePointer, _ i: Int32) -> Data? { guard let p = sqlite3_column_blob(s,i) else { return nil }; let n = Int(sqlite3_column_bytes(s,i)); return n > 0 ? Data(bytes:p,count:n) : nil }
    private func blob(_ s: OpaquePointer, _ i: Int32) -> Data? { Self.blob(s,i) }
    private static func error(_ db: OpaquePointer) -> SQLiteE6ManagedPackageRepositoryError { .sql(String(cString:sqlite3_errmsg(db))) }
    private static func textRows(_ db: OpaquePointer, _ sql: String) throws -> [String] { let s = try prepare(db,sql); defer { sqlite3_finalize(s) }; var rows:[String]=[]; while true { let rc=sqlite3_step(s); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW else { throw error(db) }; if let value=text(s,0) { rows.append(value) } }; return rows }
    private static let transient = unsafeBitCast(-1,to:sqlite3_destructor_type.self)
}

public enum SQLiteE6ManagedPackageRepositoryError: Error { case open, corrupt, sql(String) }
