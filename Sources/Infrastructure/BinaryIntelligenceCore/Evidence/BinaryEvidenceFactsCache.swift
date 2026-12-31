import Foundation

struct BinaryEvidenceFacts: Sendable {
    let sliceCount: Int
    let architectures: [String]
    let isUniversal: Bool
    let slices: [BinarySliceEvidence]
    let diagnostics: [String]
    let availableCapabilities: Set<BinaryAnalysisCapability>
    let unavailableCapabilities: Set<BinaryAnalysisCapability>
}

protocol BinaryEvidenceFactsCaching: Sendable {
    func value(for key: String) async -> BinaryEvidenceFacts?
    func insert(_ value: BinaryEvidenceFacts, for key: String) async
}

/// Process-local cache. Cache keys include content digest, requested capability set and analyzer version.
/// Persistence can later replace this adapter without changing E1-E4 or the Domain port.
actor InMemoryBinaryEvidenceFactsCache: BinaryEvidenceFactsCaching {
    private var values: [String: BinaryEvidenceFacts] = [:]
    func value(for key: String) -> BinaryEvidenceFacts? { values[key] }
    func insert(_ value: BinaryEvidenceFacts, for key: String) { values[key] = value }
}
