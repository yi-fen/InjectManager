import Foundation

/// Explicitly versioned offsets observed in the supplied historical implementation.
/// This is not treated as a universal dyld ABI; callers must select/record a profile.
public struct CoreDyldSubcacheLayoutProfile: Sendable, Equatable {
    public let identifier: String
    public let minimumHeaderSize: Int
    public let subcacheArrayOffsetField: Int
    public let subcacheArrayCountField: Int
    public init(identifier: String, minimumHeaderSize: Int = 520,
                subcacheArrayOffsetField: Int = 392, subcacheArrayCountField: Int = 396) {
        self.identifier = identifier; self.minimumHeaderSize = minimumHeaderSize
        self.subcacheArrayOffsetField = subcacheArrayOffsetField
        self.subcacheArrayCountField = subcacheArrayCountField
    }
    public static let observed21A350 = Self(identifier: "Build38/Build39/Build50-observed-21A350-r1")
}

public struct CoreDyldSubcacheEntryEvidence: Codable, Equatable, Sendable {
    public let uuid: UUID
    public let cacheVMOffset: UInt64
    public let fileSuffix: String
}

public struct CoreDyldSlideInfoEvidence: Codable, Equatable, Sendable {
    public let version: UInt32
    public let pageSize: UInt32
    public let pageStarts: [UInt16]
    public let pageExtras: [UInt16]
    public let deltaMask: UInt64?
    public let valueAdd: UInt64?
    public let authenticationValueAdd: UInt64?
}

public struct CoreDyldSlidePointerEvidence: Codable, Equatable, Sendable {
    public let slotVMAddress: UInt64
    public let rawValue: UInt64
    public let targetVMAddress: UInt64?
    public let isAuthenticated: Bool
    public let authenticationKey: UInt8?
    public let diversity: UInt16?
    public let usesAddressDiversity: Bool?
    public let nextPointerStride: UInt16
    public let authenticationSignatureVerified: Bool
}

public enum CoreDyldAdvancedDecodeError: Error, Equatable {
    case truncated, invalidRange, invalidSuffix, duplicateUUID, unsupportedSlideVersion(UInt32)
    case invalidPageSize, invalidPageStart, chainOutOfPage, chainCycle, chainLimitExceeded, addressOverflow
}

public struct CoreDyldCacheMemberEvidence: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable { case main, subcache, symbols }
    public let uuid: UUID
    public let fileName: String
    public let kind: Kind
    public let fileSize: UInt64
    public let mappings: [DyldSharedCacheMappingEvidence]
}
public struct CoreDyldSubcacheSetAuditEvidence: Codable, Equatable, Sendable {
    public let mainCacheUUID: UUID
    public let expectedSubcacheCount: Int
    public let matchedSubcacheCount: Int
    public let missingSuffixes: [String]
    public let unexpectedMembers: [String]
    public let duplicateUUIDs: [UUID]
    public let symbolFileMatched: Bool
    public let mappingCount: Int
    public let overlappingMappingRanges: [String]
    public var isComplete: Bool { missingSuffixes.isEmpty && unexpectedMembers.isEmpty && duplicateUUIDs.isEmpty && symbolFileMatched && overlappingMappingRanges.isEmpty }
}
public struct CoreDyldCacheAddressOwner: Codable, Equatable, Sendable {
    public let memberUUID: UUID
    public let memberFileName: String
    public let fileOffset: UInt64
}
public struct CoreDyldPointerOwnershipEvidence: Codable, Equatable, Sendable {
    public enum Status: String, Codable, Sendable { case resolved, ambiguous, unresolved, integrityRejected }
    public let slotVMAddress: UInt64
    public let targetVMAddress: UInt64?
    public let status: Status
    public let sourceOwner: CoreDyldCacheAddressOwner?
    public let targetOwner: CoreDyldCacheAddressOwner?
    public let diagnostics: [String]
}


/// Domain-owned contract for the advanced shared-cache evidence capabilities.
public protocol DyldSharedCacheAdvancedIntelligencePort: Sendable {
    func decodeSubcacheEntries(_ data: Data, profile: CoreDyldSubcacheLayoutProfile) throws -> [CoreDyldSubcacheEntryEvidence]
    func decodeSlideInfo(_ data: Data, fileOffset: UInt64, fileSize: UInt64) throws -> CoreDyldSlideInfoEvidence
    func resolveArm64ePage(_ info: CoreDyldSlideInfoEvidence, pageIndex: Int, pageVMAddress: UInt64, pageBytes: Data, maximumHops: Int?) throws -> [CoreDyldSlidePointerEvidence]
    func decodeCacheMember(_ data: Data, expectedUUID: UUID, fileName: String, kind: CoreDyldCacheMemberEvidence.Kind) throws -> CoreDyldCacheMemberEvidence
    func auditSubcacheSet(main: CoreDyldCacheMemberEvidence, entries: [CoreDyldSubcacheEntryEvidence], members: [CoreDyldCacheMemberEvidence], symbolFileUUID: UUID?) -> CoreDyldSubcacheSetAuditEvidence
    func verifyPointerOwnership(slotVMAddress: UInt64, rawValue: UInt64, targetVMAddress: UInt64?, expectedSourceMemberUUID: UUID, members: [CoreDyldCacheMemberEvidence], memberData: [UUID: Data], expectedMemberSHA256: [UUID: String]) -> CoreDyldPointerOwnershipEvidence
}
