import Foundation

/// E2 is a non-mutating compatibility/evidence preflight. It does not convert, rebuild,
/// sign, install, deploy, or invoke an external package transformer.
public enum E2ConversionDirection: String, Codable, Sendable { case rootlessToRootHide }
public enum E2ConversionBusinessProfile: String, Codable, Sendable { case plugin, software }
public enum E2PayloadLayoutKind: String, Codable, Sendable {
    case pureVarJB, rootFilesystemOnly, mixedVarJBAndRootFilesystem, metadataOnly, emptyOrUnrecognized, unknown
}
public enum E2AnalysisCoverage: String, Codable, Sendable {
    case notRequested, partial, completeForDeclaredRequirements, unavailable, malformed
}
/// Current E2 execution vocabulary. E2 remains a non-mutating evidence/preflight capability.
public enum E2ConversionExecutionOutcome: String, Codable, Sendable {
    case convertedArtifactProduced, definitiveFailure, unsupported, executionUnavailable
    case outputRejected, timeout, cancelled, crashed, indeterminate
}
public enum E2ConversionAssessmentStatus: String, Codable, Sendable {
    case blocked, analysisRequired, preflightComplete
    // Decode-only values for persisted Build18/Build57 assessment records; no current producer emits them.
    case capabilityUnavailable, adapterSelectionRequired, readyForAdapterExecution
}
public enum E2ConversionBlockReason: String, Codable, Sendable {
    case invalidOrUnsealedInput, incompletePackage, unsupportedDirection, environmentUnknownOrConflicting
    case businessProfileUnknownOrMixed, sourceIdentityMissing, binaryEvidenceMissingOrStale
    case packageScriptsRequireReview, installJobBindingMissing, inputManifestBindingMissing
    case evidenceExpired, evidenceDigestMismatch, packageIdentityMismatch
}

/// Package-level semantics not owned by Binary Intelligence Core.
/// Every E2 envelope is bound to one InstallJob, one E1 manifest and one sealed E1 DEB result.
public struct E2PackageEvidenceEnvelope: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let installJobIdentifier: String
    public let inputManifestDigest: String
    public let e1EvidenceDigest: String
    public let sourceSHA256: String
    public let validatorVersion: String
    public let payloadLayout: E2PayloadLayoutKind
    public let controlMetadataReviewed: Bool
    public let dependencySemanticsReviewed: Bool
    public let maintainerScriptsReviewed: Bool
    public let payloadPathMappingReviewed: Bool
    public let filesystemMetadataReviewed: Bool
    public let unsupportedFindings: [String]
    public let assessedAt: Date
    public let evidenceDigest: String

    public init(installJobIdentifier: String, inputManifestDigest: String, e1EvidenceDigest: String,
                sourceSHA256: String, validatorVersion: String, payloadLayout: E2PayloadLayoutKind = .unknown,
                controlMetadataReviewed: Bool, dependencySemanticsReviewed: Bool, maintainerScriptsReviewed: Bool,
                payloadPathMappingReviewed: Bool, filesystemMetadataReviewed: Bool,
                unsupportedFindings: [String] = [], assessedAt: Date = .now) {
        self.schemaVersion = 2
        self.installJobIdentifier = installJobIdentifier
        self.inputManifestDigest = inputManifestDigest.lowercased()
        self.e1EvidenceDigest = e1EvidenceDigest.lowercased()
        self.sourceSHA256 = sourceSHA256.lowercased()
        self.validatorVersion = validatorVersion
        self.payloadLayout = payloadLayout
        self.controlMetadataReviewed = controlMetadataReviewed
        self.dependencySemanticsReviewed = dependencySemanticsReviewed
        self.maintainerScriptsReviewed = maintainerScriptsReviewed
        self.payloadPathMappingReviewed = payloadPathMappingReviewed
        self.filesystemMetadataReviewed = filesystemMetadataReviewed
        self.unsupportedFindings = unsupportedFindings.sorted()
        self.assessedAt = assessedAt
        self.evidenceDigest = Self.digest(schemaVersion: 2, job: installJobIdentifier,
            manifest: inputManifestDigest, e1: e1EvidenceDigest, source: sourceSHA256,
            validator: validatorVersion, layout: payloadLayout, control: controlMetadataReviewed,
            dependencies: dependencySemanticsReviewed, scripts: maintainerScriptsReviewed,
            paths: payloadPathMappingReviewed, metadata: filesystemMetadataReviewed,
            findings: unsupportedFindings, date: assessedAt)
    }

    public var isComplete: Bool {
        controlMetadataReviewed && dependencySemanticsReviewed && maintainerScriptsReviewed &&
        payloadPathMappingReviewed && filesystemMetadataReviewed && unsupportedFindings.isEmpty
    }

    public func isBound(to job: String, manifest: String, e1Digest: String, source: String) -> Bool {
        schemaVersion == 2 && installJobIdentifier == job && inputManifestDigest == manifest.lowercased() &&
        e1EvidenceDigest == e1Digest.lowercased() && sourceSHA256 == source.lowercased() &&
        !validatorVersion.isEmpty && isSHA256(sourceSHA256) && isSHA256(inputManifestDigest) &&
        isSHA256(e1EvidenceDigest) && evidenceDigest == Self.digest(schemaVersion: schemaVersion,
            job: installJobIdentifier, manifest: inputManifestDigest, e1: e1EvidenceDigest, source: sourceSHA256,
            validator: validatorVersion, layout: payloadLayout, control: controlMetadataReviewed,
            dependencies: dependencySemanticsReviewed, scripts: maintainerScriptsReviewed,
            paths: payloadPathMappingReviewed, metadata: filesystemMetadataReviewed,
            findings: unsupportedFindings, date: assessedAt)
    }

    private static func digest(schemaVersion: Int, job: String, manifest: String, e1: String, source: String,
        validator: String, layout: E2PayloadLayoutKind, control: Bool, dependencies: Bool, scripts: Bool,
        paths: Bool, metadata: Bool, findings: [String], date: Date) -> String {
        let fields = ["E2-PACKAGE-EVIDENCE-2", String(schemaVersion), job, manifest.lowercased(), e1.lowercased(),
            source.lowercased(), validator, layout.rawValue, control ? "1" : "0", dependencies ? "1" : "0",
            scripts ? "1" : "0", paths ? "1" : "0", metadata ? "1" : "0",
            findings.sorted().joined(separator: "\n"), String(Int64(date.timeIntervalSince1970 * 1_000_000_000))]
        return SHA256Digest.hex(Data(fields.joined(separator: "\u{1f}").utf8))
    }
}

/// Binary Intelligence Core hand-off. E2 validates provenance; it does not parse binaries itself.
public struct E2BinaryEvidenceEnvelope: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let installJobIdentifier: String
    public let inputManifestDigest: String
    public let e1EvidenceDigest: String
    public let sourceSHA256: String
    public let analyzerVersion: String
    public let analyzerSchemaVersion: Int
    /// E2 digest over the canonical set of BIC reports; each report retains its own BIC content identity.
    public let analyzerEvidenceDigest: String?
    /// E2 envelope digest over provenance, analyzer digest, coverage and findings.
    public let evidenceDigest: String
    public let machOCoverage: E2AnalysisCoverage
    public let objectiveCCoverage: E2AnalysisCoverage
    public let analyzedComponentCount: Int
    public let unresolvedComponentCount: Int
    public let findings: [String]
    public let generatedAt: Date

    public init(installJobIdentifier: String, inputManifestDigest: String, e1EvidenceDigest: String,
                sourceSHA256: String, analyzerVersion: String, analyzerSchemaVersion: Int = 1,
                evidenceDigest: String, machOCoverage: E2AnalysisCoverage, objectiveCCoverage: E2AnalysisCoverage,
                analyzedComponentCount: Int, unresolvedComponentCount: Int, findings: [String] = [], generatedAt: Date = .now) {
        self.schemaVersion = 3; self.installJobIdentifier = installJobIdentifier
        self.inputManifestDigest = inputManifestDigest.lowercased(); self.e1EvidenceDigest = e1EvidenceDigest.lowercased()
        self.sourceSHA256 = sourceSHA256.lowercased(); self.analyzerVersion = analyzerVersion
        self.analyzerSchemaVersion = analyzerSchemaVersion
        self.analyzerEvidenceDigest = evidenceDigest.lowercased()
        self.machOCoverage = machOCoverage; self.objectiveCCoverage = objectiveCCoverage
        self.analyzedComponentCount = analyzedComponentCount; self.unresolvedComponentCount = unresolvedComponentCount
        self.findings = findings.sorted(); self.generatedAt = generatedAt
        self.evidenceDigest = Self.envelopeDigest(job: installJobIdentifier, manifest: inputManifestDigest,
            e1Digest: e1EvidenceDigest, source: sourceSHA256, analyzer: analyzerVersion,
            analyzerSchema: analyzerSchemaVersion, analyzerEvidence: evidenceDigest,
            macho: machOCoverage, objectiveC: objectiveCCoverage, analyzed: analyzedComponentCount,
            unresolved: unresolvedComponentCount, findings: findings, generatedAt: generatedAt)
    }

    public func isBound(to job: String, manifest: String, e1Digest: String, source: String) -> Bool {
        guard schemaVersion == 3, installJobIdentifier == job, inputManifestDigest == manifest.lowercased(),
              e1EvidenceDigest == e1Digest.lowercased(), sourceSHA256 == source.lowercased(),
              analyzerSchemaVersion > 0, !analyzerVersion.isEmpty,
              let analyzerEvidenceDigest, isSHA256(analyzerEvidenceDigest),
              isSHA256(sourceSHA256), isSHA256(inputManifestDigest), isSHA256(e1EvidenceDigest) else { return false }
        return evidenceDigest == Self.envelopeDigest(job: installJobIdentifier, manifest: inputManifestDigest,
            e1Digest: e1EvidenceDigest, source: sourceSHA256, analyzer: analyzerVersion,
            analyzerSchema: analyzerSchemaVersion, analyzerEvidence: analyzerEvidenceDigest,
            macho: machOCoverage, objectiveC: objectiveCCoverage, analyzed: analyzedComponentCount,
            unresolved: unresolvedComponentCount, findings: findings, generatedAt: generatedAt)
    }

    private static func envelopeDigest(job: String, manifest: String, e1Digest: String, source: String,
        analyzer: String, analyzerSchema: Int, analyzerEvidence: String, macho: E2AnalysisCoverage,
        objectiveC: E2AnalysisCoverage, analyzed: Int, unresolved: Int, findings: [String], generatedAt: Date) -> String {
        let fields = ["E2-BIC-ENVELOPE-3", job, manifest.lowercased(), e1Digest.lowercased(), source.lowercased(),
            analyzer, String(analyzerSchema), analyzerEvidence.lowercased(), macho.rawValue, objectiveC.rawValue,
            String(analyzed), String(unresolved), findings.sorted().joined(separator: "\n"),
            String(Int64(generatedAt.timeIntervalSince1970 * 1_000_000_000))]
        return SHA256Digest.hex(Data(fields.joined(separator: "\u{1f}").utf8))
    }
}

public struct E2ConversionAssessment: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let taskIdentifier: String
    public let installJobIdentifier: String
    public let inputManifestDigest: String
    public let e1EvidenceDigest: String
    public let sourceSHA256: String?
    public let sourcePackageIdentifier: String?
    public let sourceVersion: String?
    public let sourceLayout: DEBPackageLayout
    public let targetLayout: DEBPackageLayout
    public let businessProfile: E2ConversionBusinessProfile?
    public let direction: E2ConversionDirection
    public let status: E2ConversionAssessmentStatus
    public let blockReasons: [E2ConversionBlockReason]
    public let diagnostics: [String]
    public let assessedAt: Date
    public let expiresAt: Date
    public let environmentFingerprint: String
    public let evidenceDigest: String

    public init(taskIdentifier: String, installJobIdentifier: String, inputManifestDigest: String,
                e1EvidenceDigest: String, sourceSHA256: String?, sourcePackageIdentifier: String?, sourceVersion: String?,
                sourceLayout: DEBPackageLayout, targetLayout: DEBPackageLayout,
                businessProfile: E2ConversionBusinessProfile?, direction: E2ConversionDirection = .rootlessToRootHide,
                status: E2ConversionAssessmentStatus, blockReasons: [E2ConversionBlockReason] = [],
                diagnostics: [String] = [], assessedAt: Date = .now, expiresAt: Date,
                environmentFingerprint: String) {
        self.schemaVersion = 2; self.taskIdentifier = taskIdentifier; self.installJobIdentifier = installJobIdentifier
        self.inputManifestDigest = inputManifestDigest.lowercased(); self.e1EvidenceDigest = e1EvidenceDigest.lowercased()
        self.sourceSHA256 = sourceSHA256?.lowercased(); self.sourcePackageIdentifier = sourcePackageIdentifier
        self.sourceVersion = sourceVersion; self.sourceLayout = sourceLayout; self.targetLayout = targetLayout
        self.businessProfile = businessProfile; self.direction = direction; self.status = status
        self.blockReasons = blockReasons; self.diagnostics = diagnostics; self.assessedAt = assessedAt
        self.expiresAt = expiresAt; self.environmentFingerprint = environmentFingerprint.lowercased()
        self.evidenceDigest = SHA256Digest.hex(Data(["E2-ASSESSMENT-2", taskIdentifier, installJobIdentifier,
            inputManifestDigest.lowercased(), e1EvidenceDigest.lowercased(), sourceSHA256?.lowercased() ?? "",
            sourcePackageIdentifier ?? "", sourceVersion ?? "", sourceLayout.rawValue, targetLayout.rawValue,
            businessProfile?.rawValue ?? "", direction.rawValue, status.rawValue,
            blockReasons.map(\.rawValue).joined(separator: ","), environmentFingerprint.lowercased(),
            String(Int64(assessedAt.timeIntervalSince1970 * 1_000_000_000)),
            String(Int64(expiresAt.timeIntervalSince1970 * 1_000_000_000))].joined(separator: "\u{1f}").utf8))
    }

    public func isFresh(now: Date = .now, job: String, manifest: String, e1Digest: String, source: String,
                        environment: String) -> Bool {
        schemaVersion == 2 && status == .preflightComplete && now >= assessedAt && now < expiresAt &&
        installJobIdentifier == job && inputManifestDigest == manifest.lowercased() &&
        e1EvidenceDigest == e1Digest.lowercased() && sourceSHA256 == source.lowercased() &&
        environmentFingerprint == environment.lowercased() &&
        evidenceDigest == Self.recalculateDigest(self)
    }

    private static func recalculateDigest(_ value: E2ConversionAssessment) -> String {
        SHA256Digest.hex(Data(["E2-ASSESSMENT-2", value.taskIdentifier, value.installJobIdentifier,
            value.inputManifestDigest, value.e1EvidenceDigest, value.sourceSHA256 ?? "",
            value.sourcePackageIdentifier ?? "", value.sourceVersion ?? "", value.sourceLayout.rawValue,
            value.targetLayout.rawValue, value.businessProfile?.rawValue ?? "", value.direction.rawValue,
            value.status.rawValue, value.blockReasons.map(\.rawValue).joined(separator: ","),
            value.environmentFingerprint, String(Int64(value.assessedAt.timeIntervalSince1970 * 1_000_000_000)),
            String(Int64(value.expiresAt.timeIntervalSince1970 * 1_000_000_000))].joined(separator: "\u{1f}").utf8))
    }
}

public struct E2EvidenceRecord: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let installJobIdentifier: String
    public let inputManifestDigest: String
    public let e1EvidenceDigest: String
    public let sourceSHA256: String
    public let packageEvidence: E2PackageEvidenceEnvelope
    public let binaryEvidence: E2BinaryEvidenceEnvelope
    public let assessment: E2ConversionAssessment
    public let createdAt: Date
    public let expiresAt: Date
    public let evidenceDigest: String

    public init(packageEvidence: E2PackageEvidenceEnvelope, binaryEvidence: E2BinaryEvidenceEnvelope,
                assessment: E2ConversionAssessment, createdAt: Date = .now, lifetime: TimeInterval = 900) {
        self.id = UUID().uuidString.lowercased(); self.installJobIdentifier = assessment.installJobIdentifier
        self.inputManifestDigest = assessment.inputManifestDigest; self.e1EvidenceDigest = assessment.e1EvidenceDigest
        self.sourceSHA256 = assessment.sourceSHA256 ?? ""; self.packageEvidence = packageEvidence
        self.binaryEvidence = binaryEvidence; self.assessment = assessment; self.createdAt = createdAt
        self.expiresAt = min(assessment.expiresAt, createdAt.addingTimeInterval(max(1, min(lifetime, 86_400))))
        let parts = ["E2-RECORD-2", id, installJobIdentifier, inputManifestDigest, e1EvidenceDigest,
            sourceSHA256, packageEvidence.evidenceDigest, binaryEvidence.evidenceDigest,
            assessment.evidenceDigest, String(Int64(createdAt.timeIntervalSince1970 * 1_000_000_000)),
            String(Int64(expiresAt.timeIntervalSince1970 * 1_000_000_000))]
        self.evidenceDigest = SHA256Digest.hex(Data(parts.joined(separator: "\u{1f}").utf8))
    }

    public func isValid(now: Date = .now, job: String, manifest: String, e1Digest: String, source: String,
                        environment: String) -> Bool {
        guard now >= createdAt, now < expiresAt, installJobIdentifier == job,
              inputManifestDigest == manifest.lowercased(), e1EvidenceDigest == e1Digest.lowercased(),
              sourceSHA256 == source.lowercased(), packageEvidence.isBound(to: job, manifest: manifest, e1Digest: e1Digest, source: source),
              binaryEvidence.isBound(to: job, manifest: manifest, e1Digest: e1Digest, source: source),
              assessment.isFresh(now: now, job: job, manifest: manifest, e1Digest: e1Digest, source: source, environment: environment),
              assessment.expiresAt >= expiresAt else { return false }
        let parts = ["E2-RECORD-2", id, installJobIdentifier, inputManifestDigest, e1EvidenceDigest,
            sourceSHA256, packageEvidence.evidenceDigest, binaryEvidence.evidenceDigest,
            assessment.evidenceDigest, String(Int64(createdAt.timeIntervalSince1970 * 1_000_000_000)),
            String(Int64(expiresAt.timeIntervalSince1970 * 1_000_000_000))]
        return evidenceDigest == SHA256Digest.hex(Data(parts.joined(separator: "\u{1f}").utf8))
    }
}

private func isSHA256(_ value: String) -> Bool {
    value.count == 64 && value.allSatisfy { $0.isHexDigit }
}
