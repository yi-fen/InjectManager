import Foundation

/// Shared four-byte signature classifier only. Structural Mach-O parsing remains exclusively in Binary Intelligence Core.
public enum BinaryFileMagic {
    public static func isMachO(_ data: Data) -> Bool {
        guard data.count >= 4 else { return false }
        let bytes = Array(data.prefix(4))
        return [[0xfe,0xed,0xfa,0xce],[0xce,0xfa,0xed,0xfe],[0xfe,0xed,0xfa,0xcf],[0xcf,0xfa,0xed,0xfe],
                [0xca,0xfe,0xba,0xbe],[0xbe,0xba,0xfe,0xca],[0xca,0xfe,0xba,0xbf],[0xbf,0xba,0xfe,0xca]].contains(bytes)
    }
}

/// Distinguishes the one automatic inventory scan on software entry from a user-requested refresh.
public enum BinaryIntelligenceScanTrigger: String, Codable, Sendable { case pageEntry, userRefresh, detailEntry, injectionPreparation }

/// A scan session is provenance, not a time-to-live lease. Starting a newer session never
/// invalidates evidence from an earlier session when content and analyzer identities still match.
public struct BinaryIntelligenceScanSession: Codable, Equatable, Sendable {
    public let identifier: String
    public let startedAt: Date
    public let trigger: BinaryIntelligenceScanTrigger
    public init(identifier: String = UUID().uuidString, startedAt: Date = .now,
                trigger: BinaryIntelligenceScanTrigger = .pageEntry) {
        self.identifier = identifier; self.startedAt = startedAt; self.trigger = trigger
    }
}

/// Context records where evidence came from without making scan-session age an expiry condition.
public struct BinaryIntelligenceEvidenceContext: Codable, Equatable, Sendable {
    public let scanSession: BinaryIntelligenceScanSession?
    public let targetIdentity: String?
    public let source: String
    public init(scanSession: BinaryIntelligenceScanSession? = nil, targetIdentity: String? = nil, source: String) {
        self.scanSession = scanSession; self.targetIdentity = targetIdentity; self.source = source
    }
}

/// Stable, versioned technical facts requested by E1-E9 and inventory scanners. These are observations, not business decisions.
public struct BinaryAnalysisRequest: Sendable {
    public let inputID: String
    public let relativePath: String
    public let data: Data
    public let expectedSHA256: String?
    public let requestedCapabilities: Set<BinaryAnalysisCapability>
    public let evidenceContext: BinaryIntelligenceEvidenceContext?
    public let requestedAnalysisLevel: BinaryIntelligenceAnalysisLevel?
    public let requestPriority: BinaryIntelligenceRequestPriority
    public let analysisDeadline: Date?

    public init(inputID: String, relativePath: String, data: Data, expectedSHA256: String? = nil,
                requestedCapabilities: Set<BinaryAnalysisCapability> = [.machOHeader, .loadCommands, .objectiveCSections],
                evidenceContext: BinaryIntelligenceEvidenceContext? = nil,
                requestedAnalysisLevel: BinaryIntelligenceAnalysisLevel? = nil,
                requestPriority: BinaryIntelligenceRequestPriority = .normal,
                analysisDeadline: Date? = nil) {
        self.inputID = inputID
        self.relativePath = relativePath
        self.data = data
        self.expectedSHA256 = expectedSHA256?.lowercased()
        self.requestedCapabilities = requestedCapabilities
        self.evidenceContext = evidenceContext
        self.requestedAnalysisLevel = requestedAnalysisLevel
        self.requestPriority = requestPriority
        self.analysisDeadline = analysisDeadline
    }

    public func requesting(_ capabilities: Set<BinaryAnalysisCapability>) -> BinaryAnalysisRequest {
        BinaryAnalysisRequest(inputID: inputID, relativePath: relativePath, data: data,
            expectedSHA256: expectedSHA256, requestedCapabilities: capabilities, evidenceContext: evidenceContext,
            requestedAnalysisLevel: requestedAnalysisLevel, requestPriority: requestPriority, analysisDeadline: analysisDeadline)
    }

    public func withDeadline(_ deadline: Date) -> BinaryAnalysisRequest {
        BinaryAnalysisRequest(inputID: inputID, relativePath: relativePath, data: data, expectedSHA256: expectedSHA256,
            requestedCapabilities: requestedCapabilities, evidenceContext: evidenceContext,
            requestedAnalysisLevel: requestedAnalysisLevel, requestPriority: requestPriority, analysisDeadline: deadline)
    }
}

/// Analysis depth is an execution-cost classification, not a data-read permission.
public enum BinaryIntelligenceAnalysisLevel: String, Codable, Sendable {
    case inventoryDiscovery
    case detailEnrichment
    case injectionPreparation
    case dyldCacheAnalysis
    case businessDemand
}

public enum BinaryIntelligenceRequestPriority: Int, Codable, Sendable {
    case background = 0
    case normal = 1
    case userInitiated = 2
    case critical = 3
}

/// Read-through reuses valid evidence; forceRefresh bypasses stored evidence but still persists the refreshed result.
public enum BinaryIntelligenceExecutionMode: String, Codable, Sendable {
    case readThrough
    case forceRefresh
}


public enum BinaryAnalysisCapability: String, Codable, Hashable, Sendable {
    case machOHeader, universalBinary, loadCommands, sections, dependencies
    case symbolTable, exports, binds
    case objectiveCSections, objectiveCMetadata, linkEdit, chainedFixups, dyldSharedCache, pointerOwnership
}

/// Explicit capability ownership prevents the generic Mach-O analyzer from advertising
/// dyld-cache or advanced ownership operations as if they were ordinary Mach-O evidence.
public enum BinaryIntelligenceCapabilityRoute: String, Codable, Sendable {
    case machOCanonicalEvidence
    case objectiveCRuntimeCanonicalEvidence
    case dyldSharedCacheCanonicalEvidence
    case advancedOperationOnly
}

public enum BinaryIntelligenceCapabilityCatalog {
    public static func route(for capability: BinaryAnalysisCapability) -> BinaryIntelligenceCapabilityRoute {
        switch capability {
        case .objectiveCSections, .objectiveCMetadata:
            return .objectiveCRuntimeCanonicalEvidence
        case .dyldSharedCache:
            return .dyldSharedCacheCanonicalEvidence
        case .pointerOwnership:
            return .advancedOperationOnly
        case .machOHeader, .universalBinary, .loadCommands, .sections, .dependencies,
             .symbolTable, .exports, .binds, .linkEdit, .chainedFixups:
            return .machOCanonicalEvidence
        }
    }

    public static let machOCanonicalCapabilities: Set<BinaryAnalysisCapability> = Set(
        BinaryAnalysisCapability.allCases.filter { route(for: $0) == .machOCanonicalEvidence })
    public static let objectiveCCanonicalCapabilities: Set<BinaryAnalysisCapability> = Set(
        BinaryAnalysisCapability.allCases.filter { route(for: $0) == .objectiveCRuntimeCanonicalEvidence })
    public static let machOAndObjectiveCCanonicalCapabilities: Set<BinaryAnalysisCapability> =
        machOCanonicalCapabilities.union(objectiveCCanonicalCapabilities)
}

extension BinaryAnalysisCapability: CaseIterable {}

public enum EvidenceConfidence: String, Codable, Sendable { case observed, inferred, unavailable, malformed }
public enum EvidenceOrigin: String, Codable, Sendable { case fileBytes, archiveMember, sharedCacheFile, suppliedMetadata }

public struct ObjectiveCSectionEvidence: Codable, Equatable, Sendable {
    public let architecture: String
    public let sectionIdentities: [String]
    public let recognizedObjectiveCSections: [String]
    public let hasObjectiveCSectionEvidence: Bool
    public let confidence: EvidenceConfidence
}

public struct BinaryObjectiveCMethodEvidence: Codable, Equatable, Sendable {
    public let selector: String?
    public let typeEncoding: String?
    public let implementationVMAddress: UInt64?
    public let isClassMethod: Bool
    public let isRelativeEntry: Bool
}

public struct BinaryObjectiveCIvarEvidence: Codable, Equatable, Sendable {
    public let name: String
    public let typeEncoding: String?
    public let instanceOffset: UInt32?
    public let alignmentExponent: UInt32?
    public let size: UInt32?
}

public struct BinaryObjectiveCPropertyEvidence: Codable, Equatable, Sendable {
    public let name: String
    public let attributes: String?
    public let typeEncoding: String?
    public let getterName: String?
    public let setterName: String?
    public let isReadonly: Bool
    public let isCopy: Bool
    public let isRetain: Bool
    public let isWeak: Bool
    public let isDynamic: Bool
    public let backingIvarName: String?
}

public struct BinaryObjectiveCProtocolMethodEvidence: Codable, Equatable, Sendable {
    public let requirement: String
    public let selector: String?
    public let typeEncoding: String?
}

public struct BinaryObjectiveCObjectEvidence: Codable, Equatable, Sendable {
    public let kind: String
    public let name: String?
    public let vmAddress: UInt64?
    public let section: String
    public let methods: [BinaryObjectiveCMethodEvidence]
    public let superclassName: String?
    public let isMetaclass: Bool
    public let classROFlags: UInt32?
    public let instanceStart: UInt32?
    public let instanceSize: UInt32?
    public let ivars: [BinaryObjectiveCIvarEvidence]
    public let properties: [BinaryObjectiveCPropertyEvidence]
    public let targetClassName: String?
    public let adoptedProtocolNames: [String]
    public let inheritedProtocolNames: [String]
    public let protocolMethods: [BinaryObjectiveCProtocolMethodEvidence]
    public let classProperties: [BinaryObjectiveCPropertyEvidence]
    public let diagnostics: [String]
}

public struct ObjectiveCMetadataEvidence: Codable, Equatable, Sendable {
    public let parsedClassCount: Int
    public let parsedCategoryCount: Int
    public let parsedProtocolCount: Int
    public let unresolvedPointerCount: Int
    public let objects: [BinaryObjectiveCObjectEvidence]
    public let diagnostics: [String]
}

public struct BinarySymbolEvidence: Codable, Equatable, Sendable {
    public let index: UInt32
    public let name: String
    public let value: UInt64
    public let isExternal: Bool
    public let isUndefined: Bool
}

public struct BinaryExportEvidence: Codable, Equatable, Sendable {
    public let name: String
    public let flags: UInt64
    public let address: UInt64?
    public let reexportOrdinal: UInt64?
    public let importedName: String?
    public let resolver: UInt64?
}

public struct BinaryBindEvidence: Codable, Equatable, Sendable {
    public let stream: String
    public let symbol: String
    public let libraryOrdinal: Int64
    public let addend: Int64
    public let vmAddress: UInt64?
    public let fileOffset: UInt64?
    public let weakImport: Bool
}

public struct BinaryPointerSlotEvidence: Codable, Equatable, Sendable {
    public let slotVMAddress: UInt64
    public let slotFileOffset: UInt64?
    public let rawValue: UInt64
    public let source: String
    public let pointerFormat: UInt16?
    public let targetVMAddress: UInt64?
    public let importOrdinal: UInt32?
    public let symbolName: String?
    public let libraryOrdinal: Int64?
    public let weakImport: Bool
    public let addend: Int64?
    public let isAuthenticated: Bool
    public let authenticationKey: UInt8?
    public let diversity: UInt16?
    public let addressDiversity: Bool
    public let diagnostics: [String]
}

public struct BinaryLinkEditEvidence: Codable, Equatable, Sendable {
    public let symbols: [BinarySymbolEvidence]
    public let exports: [BinaryExportEvidence]
    public let binds: [BinaryBindEvidence]
    public let chainedImportCount: Int
    public let chainedPointers: [BinaryPointerSlotEvidence]
    public let diagnostics: [String]
}

public struct BinarySliceEvidence: Codable, Equatable, Sendable {
    public let architecture: String
    public let cpuType: UInt32
    public let cpuSubtype: UInt32
    public let fileType: UInt32
    public let is64Bit: Bool
    public let uuid: String?
    public let installName: String?
    public let dylibTimestamp: UInt32?
    public let dylibCurrentVersion: UInt32?
    public let dylibCompatibilityVersion: UInt32?
    public let sourceVersion: UInt64?
    public let platform: UInt32?
    public let minimumOS: UInt32?
    public let dependencies: [String]
    public let runpaths: [String]
    public let sections: [String]
    public let objectiveC: ObjectiveCSectionEvidence
    public let hasExportsTrie: Bool
    public let hasChainedFixups: Bool
    public let objectiveCMetadata: ObjectiveCMetadataEvidence?
    public let linkEdit: BinaryLinkEditEvidence?
}

/// A business-domain reference to canonical BIC evidence. It deliberately stores no parser payload.
public struct BinaryEvidenceReference: Codable, Equatable, Sendable {
    public let contentSHA256: String
    public let analyzerVersion: String
    public let schemaVersion: Int
    public let availableCapabilities: [String]
    public let unavailableCapabilities: [String]
    public let byteCount: UInt64
    public init(report: BinaryEvidenceReport) {
        contentSHA256 = report.contentSHA256 ?? ""
        analyzerVersion = report.analyzerVersion
        schemaVersion = report.schemaVersion
        availableCapabilities = report.availableCapabilities.map(\.rawValue).sorted()
        unavailableCapabilities = report.unavailableCapabilities.map(\.rawValue).sorted()
        byteCount = report.byteCount
    }
}

public struct BinaryEvidenceReport: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 2
    public let schemaVersion: Int
    public let inputID: String
    public let relativePath: String
    public let byteCount: UInt64
    public let contentSHA256: String?
    public let origin: EvidenceOrigin
    public let confidence: EvidenceConfidence
    public let sliceCount: Int
    public let architectures: [String]
    public let isUniversal: Bool
    public let slices: [BinarySliceEvidence]
    public let diagnostics: [String]
    public let analyzerVersion: String
    public let availableCapabilities: Set<BinaryAnalysisCapability>
    public let unavailableCapabilities: Set<BinaryAnalysisCapability>
}

/// Domain-owned port. Infrastructure implements it; E1-E5 consume it through Application without importing parser types.
public protocol BinaryEvidenceProviding: Sendable {
    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport
}

/// Infrastructure Core and the Application coordinator both satisfy this stable request contract.
/// Production composition injects the Application coordinator; direct Core conformance remains useful
/// for isolated parser tests and infrastructure verification.
public protocol BinaryIntelligencePort: BinaryEvidenceProviding {}

public enum BinaryIntelligenceError: Error, Equatable { case unsupportedFormat, malformedInput(String), integrityMismatch(expected: String, actual: String), unavailableCapability(BinaryAnalysisCapability), policyRejected(String) }


/// Structured, business-neutral dyld shared-cache header and mapping evidence.
/// It intentionally does not claim that every cache image or optimization table was decoded.
public struct DyldSharedCacheMappingEvidence: Codable, Equatable, Sendable {
    public let address: UInt64
    public let size: UInt64
    public let fileOffset: UInt64
    public let maxProtection: UInt32
    public let initialProtection: UInt32
}
public struct DyldSharedCacheEvidenceReport: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let inputID: String
    public let byteCount: UInt64
    public let magic: String
    public let uuid: String?
    public let mappingCount: UInt32
    public let imageCount: UInt32?
    public let mappings: [DyldSharedCacheMappingEvidence]
    public let diagnostics: [String]
    public let analyzerVersion: String
    public let confidence: EvidenceConfidence
}
public struct DyldSharedCacheAnalysisRequest: Sendable {
    public let inputID: String
    public let data: Data
    public let evidenceContext: BinaryIntelligenceEvidenceContext?
    public let analysisDeadline: Date?
    public init(inputID: String, data: Data, evidenceContext: BinaryIntelligenceEvidenceContext? = nil, analysisDeadline: Date? = nil) {
        self.inputID = inputID; self.data = data; self.evidenceContext = evidenceContext; self.analysisDeadline = analysisDeadline
    }
}
public protocol DyldSharedCacheIntelligencePort: Sendable {
    func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest) async throws -> DyldSharedCacheEvidenceReport
}

/// Unified shared Core contract: all binary consumers use one infrastructure capability surface.
/// dyld Shared Cache remains a separate typed operation because its evidence model differs from Mach-O slices.
/// Identifies the requesting business capability without transferring business decisions into BIC.
public enum BinaryIntelligenceConsumer: String, Codable, Sendable {
    case e1InputProcessing
    case e2DEBConversion
    case e3PluginAnalysis
    case e4ApplicationAnalysis
    case e5PlistConfiguration
    case e6ManagedInstallation
    case e7EnvironmentAnalysis
    case e8InventoryManagement
    case e9RepositoryManagement
    case applicationInventoryScanner
    case pluginInventoryScanner
    case dyldCacheScanner
    case applicationDetail
    case pluginDetail
    case injectionPreparation
}

/// Application-owned delivery metadata; the report remains a business-neutral technical artifact.
public struct BinaryIntelligenceDelivery: Sendable {
    public let consumer: BinaryIntelligenceConsumer
    public let report: BinaryEvidenceReport
    public init(consumer: BinaryIntelligenceConsumer, report: BinaryEvidenceReport) {
        self.consumer = consumer; self.report = report
    }
}

/// Complete BIC infrastructure surface. Application-facing consumers must use BinaryIntelligenceGateway,
/// never this infrastructure contract directly.
public protocol BinaryIntelligenceCorePort: BinaryIntelligencePort, DyldSharedCacheIntelligencePort, DyldSharedCacheAdvancedIntelligencePort {}

/// One typed request surface spanning Mach-O, Objective-C Runtime metadata and dyld Shared Cache.
/// The gateway is the only production entry point exposed to E1-E9 and inventory scanners.
public protocol BinaryIntelligenceGateway: BinaryEvidenceProviding {
    /// Read-only access to every valid canonical BIC evidence partition for a content identity.
    /// This operation is deliberately not gated by analysis-execution policy or consumer tier.
    func readAllEvidence(contentSHA256: String, for consumer: BinaryIntelligenceConsumer,
                         now: Date) async throws -> [BinaryIntelligenceEvidenceRecord]
    func execute(_ request: BinaryAnalysisRequest, for consumer: BinaryIntelligenceConsumer,
                 mode: BinaryIntelligenceExecutionMode) async throws -> BinaryIntelligenceDelivery
    func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest, for consumer: BinaryIntelligenceConsumer,
                            mode: BinaryIntelligenceExecutionMode) async throws -> DyldSharedCacheEvidenceReport
}

public extension BinaryIntelligenceGateway {
    func execute(_ request: BinaryAnalysisRequest, for consumer: BinaryIntelligenceConsumer) async throws -> BinaryIntelligenceDelivery {
        try await execute(request, for: consumer, mode: .readThrough)
    }
}

/// Canonical BIC evidence persistence record. Business inventory and receipts are deliberately excluded.
public struct BinaryIntelligenceEvidenceRecord: Codable, Sendable {
    public enum Domain: String, Codable, Sendable { case machO, objectiveCRuntime, dyldSharedCache }
    /// legacyTTL exists only to decode/quarantine Build77 rows; it is never served by current reads.
    public enum FreshnessMode: String, Codable, Sendable { case legacyTTL, identityValidated }
    public let domain: Domain
    public let contentSHA256: String
    public let analyzerVersion: String
    public let schemaVersion: Int
    public let capabilities: Set<BinaryAnalysisCapability>
    public let analyzedAt: Date
    /// Retained only to preserve quarantined Build77 rows until their original expiry; ignored by current reads.
    public let expiresAt: Date
    public let payload: Data
    public let freshnessMode: FreshnessMode
    public let scanSessionID: String?
    public let scanSessionStartedAt: Date?
    public let targetIdentity: String?
    public let evidenceSource: String
    public let generation: Int
    public init(domain: Domain, contentSHA256: String, analyzerVersion: String, schemaVersion: Int,
                capabilities: Set<BinaryAnalysisCapability>, analyzedAt: Date, expiresAt: Date, payload: Data,
                freshnessMode: FreshnessMode = .identityValidated, scanSessionID: String? = nil,
                scanSessionStartedAt: Date? = nil, targetIdentity: String? = nil,
                evidenceSource: String = "analysis", generation: Int = 1) {
        self.domain = domain; self.contentSHA256 = contentSHA256.lowercased(); self.analyzerVersion = analyzerVersion
        self.schemaVersion = schemaVersion; self.capabilities = capabilities; self.analyzedAt = analyzedAt
        self.expiresAt = expiresAt; self.payload = payload; self.freshnessMode = freshnessMode
        self.scanSessionID = scanSessionID; self.scanSessionStartedAt = scanSessionStartedAt
        self.targetIdentity = targetIdentity; self.evidenceSource = evidenceSource; self.generation = max(1, generation)
    }
}

/// BIC-owned canonical store. E8 inventory snapshots must not implement this port.
public protocol BinaryIntelligenceEvidenceRepository: Sendable {
    func find(domain: BinaryIntelligenceEvidenceRecord.Domain, contentSHA256: String, analyzerVersion: String,
              schemaVersion: Int, requiredCapabilities: Set<BinaryAnalysisCapability>, now: Date) async throws -> BinaryIntelligenceEvidenceRecord?
    /// Returns the freshest/highest-coverage valid candidate even when it covers only part of the request.
    func findBestCoverage(domain: BinaryIntelligenceEvidenceRecord.Domain, contentSHA256: String, analyzerVersion: String,
                          schemaVersion: Int, now: Date) async throws -> BinaryIntelligenceEvidenceRecord?
    /// Returns every valid capability partition for this content identity. Consumers merge partitions in Application.
    func findAllCoverage(domain: BinaryIntelligenceEvidenceRecord.Domain, contentSHA256: String, analyzerVersion: String,
                         schemaVersion: Int, now: Date) async throws -> [BinaryIntelligenceEvidenceRecord]
    func save(_ record: BinaryIntelligenceEvidenceRecord) async throws
    func invalidate(domain: BinaryIntelligenceEvidenceRecord.Domain?, contentSHA256: String?, reason: String, at: Date) async throws
    func registerScanSession(_ session: BinaryIntelligenceScanSession) async throws
}

public extension BinaryIntelligenceEvidenceRepository {
    func findAllCoverage(domain: BinaryIntelligenceEvidenceRecord.Domain, contentSHA256: String, analyzerVersion: String,
                         schemaVersion: Int, now: Date) async throws -> [BinaryIntelligenceEvidenceRecord] {
        if let best = try await findBestCoverage(domain: domain, contentSHA256: contentSHA256,
            analyzerVersion: analyzerVersion, schemaVersion: schemaVersion, now: now) { return [best] }
        return []
    }
}
