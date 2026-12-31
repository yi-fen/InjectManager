import Foundation

public protocol InstallJobRepository: Sendable {
    func insert(_ job: InstallJob) async throws
    func update(_ job: InstallJob, expectedRevision: Int64) async throws
    func find(id: InstallJobID) async throws -> InstallJob?
    func unfinishedJobs() async throws -> [InstallJob]
    func recentJobs(limit: Int) async throws -> [InstallJob]
    func saveDPKGIntent(_ intent: DPKGExecutionIntent) async throws
    func updateDPKGIntent(_ intent: DPKGExecutionIntent) async throws
    func dpkgIntent(jobID: InstallJobID) async throws -> DPKGExecutionIntent?
    func recoverableDPKGIntents() async throws -> [DPKGExecutionIntent]
}

/// Persisted, expiring E2 evidence is keyed to the exact InstallJob, E1 manifest and source DEB.
public protocol E2EvidenceRepository: Sendable {
    func save(_ record: E2EvidenceRecord) async throws
    func find(jobIdentifier: String, sourceSHA256: String, inputManifestDigest: String) async throws -> E2EvidenceRecord?
    func allRecords() async throws -> [E2EvidenceRecord]
}
public extension E2EvidenceRepository {
    func allRecords() async throws -> [E2EvidenceRecord] { [] }
}
public extension InstallJobRepository { func recentJobs(limit: Int) async throws -> [InstallJob] { try await unfinishedJobs() } }
