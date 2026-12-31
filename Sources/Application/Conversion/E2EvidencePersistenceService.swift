import Foundation

/// Persists E2 evidence only after the complete provenance chain has been revalidated.
/// Retrieval is fail-closed: expired or differently-bound records are treated as absent.
public struct E2EvidencePersistenceService: Sendable {
    private let repository: any E2EvidenceRepository
    private let publisher: BusinessDataRepositoryPublisherAdapter?
    private let installJobs: (any InstallJobRepository)?
    public init(repository: any E2EvidenceRepository, publisher: BusinessDataRepositoryPublisherAdapter? = nil,
                installJobs: (any InstallJobRepository)? = nil) {
        self.repository = repository; self.publisher = publisher; self.installJobs = installJobs
    }

    @discardableResult
    public func persist(packageEvidence: E2PackageEvidenceEnvelope, binaryEvidence: E2BinaryEvidenceEnvelope,
                        assessment: E2ConversionAssessment, now: Date = .now) async throws -> E2EvidenceRecord {
        guard assessment.status == .preflightComplete,
              packageEvidence.isBound(to: assessment.installJobIdentifier, manifest: assessment.inputManifestDigest,
                e1Digest: assessment.e1EvidenceDigest, source: assessment.sourceSHA256 ?? ""),
              binaryEvidence.isBound(to: assessment.installJobIdentifier, manifest: assessment.inputManifestDigest,
                e1Digest: assessment.e1EvidenceDigest, source: assessment.sourceSHA256 ?? ""),
              assessment.isFresh(now: now, job: assessment.installJobIdentifier,
                manifest: assessment.inputManifestDigest, e1Digest: assessment.e1EvidenceDigest,
                source: assessment.sourceSHA256 ?? "", environment: assessment.environmentFingerprint) else {
            throw E2EvidencePersistenceError.invalidOrStaleEvidence
        }
        let record = E2EvidenceRecord(packageEvidence: packageEvidence, binaryEvidence: binaryEvidence,
                                      assessment: assessment, createdAt: now)
        guard record.isValid(now: now, job: assessment.installJobIdentifier, manifest: assessment.inputManifestDigest,
            e1Digest: assessment.e1EvidenceDigest, source: assessment.sourceSHA256 ?? "",
            environment: assessment.environmentFingerprint) else { throw E2EvidencePersistenceError.invalidOrStaleEvidence }
        if let installJobs,
           try await installJobs.find(id: InstallJobID(record.installJobIdentifier)) == nil {
            throw E2EvidencePersistenceError.invalidOrStaleEvidence
        }
        try await repository.save(record)
        if let publisher {
            let revision = UInt64(max(1, record.createdAt.timeIntervalSince1970 * 1_000))
            try await publisher.publish(kind: .conversionResult, entityID: record.id,
                revision: revision, value: record, sourceRecordIDs: [record.installJobIdentifier],
                correlationID: record.installJobIdentifier, updatedAt: record.createdAt)
        }
        return record
    }

    /// Replays unexpired authoritative E2 records into the shared projection store.
    /// Stable record identity/revision makes this operation safe to repeat after a crash.
    public func republishPersistedRecords(now: Date = .now) async throws {
        guard let publisher else { return }
        for record in try await repository.allRecords() where record.expiresAt > now {
            if let installJobs, try await installJobs.find(id: InstallJobID(record.installJobIdentifier)) == nil { continue }
            guard record.isValid(now: now, job: record.installJobIdentifier,
                manifest: record.inputManifestDigest, e1Digest: record.e1EvidenceDigest,
                source: record.sourceSHA256, environment: record.assessment.environmentFingerprint) else { continue }
            let revision = UInt64(max(1, record.createdAt.timeIntervalSince1970 * 1_000))
            try await publisher.publish(kind: .conversionResult, entityID: record.id,
                revision: revision, value: record, sourceRecordIDs: [record.installJobIdentifier],
                correlationID: record.installJobIdentifier, updatedAt: record.createdAt)
        }
    }

    public func loadValid(jobIdentifier: String, sourceSHA256: String, inputManifestDigest: String,
                          e1EvidenceDigest: String, environment: DeviceEnvironmentSnapshot,
                          now: Date = .now) async throws -> E2EvidenceRecord? {
        if let installJobs, try await installJobs.find(id: InstallJobID(jobIdentifier)) == nil { return nil }
        guard let record = try await repository.find(jobIdentifier: jobIdentifier,
            sourceSHA256: sourceSHA256, inputManifestDigest: inputManifestDigest) else { return nil }
        let fingerprint = E2ConversionArchitectureService.environmentFingerprint(environment)
        guard record.isValid(now: now, job: jobIdentifier, manifest: inputManifestDigest,
            e1Digest: e1EvidenceDigest, source: sourceSHA256, environment: fingerprint) else { return nil }
        return record
    }
}

public enum E2EvidencePersistenceError: Error, Equatable { case invalidOrStaleEvidence }
