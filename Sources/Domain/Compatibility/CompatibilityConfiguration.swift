import Foundation

/// E5 consumes inventory and analysis facts; it never performs filesystem discovery.
/// Only the unambiguous Filter.Bundles-only schema is currently safe for automatic rewriting.
/// E7 evidence captured by a target-device verification run. A documentation-only
/// capability profile cannot create this record. Build12 ships no pre-approved records.
public struct E7FilterSchemaVerificationRecord: Codable, Equatable, Sendable {
    public let recordIdentifier: String
    public let deviceIdentifier: String
    public let frameworkIdentifier: String
    public let frameworkVersion: String
    public let observedRuntimeVersion: String
    public let schemaIdentifier: String
    public let frameworkBinarySHA256: String
    public let fixtureSHA256: String
    public let attestationKeyIdentifier: String
    public let attestationSignature: String
    public let passed: Bool
    public let verifiedAt: Date
    public init(recordIdentifier: String, deviceIdentifier: String, frameworkIdentifier: String,
                frameworkVersion: String, observedRuntimeVersion: String, schemaIdentifier: String,
                frameworkBinarySHA256: String, fixtureSHA256: String,
                attestationKeyIdentifier: String = "untrusted", attestationSignature: String = "",
                passed: Bool, verifiedAt: Date = .now) {
        self.recordIdentifier = recordIdentifier; self.deviceIdentifier = deviceIdentifier
        self.frameworkIdentifier = frameworkIdentifier; self.frameworkVersion = frameworkVersion
        self.observedRuntimeVersion = observedRuntimeVersion; self.schemaIdentifier = schemaIdentifier
        self.frameworkBinarySHA256 = frameworkBinarySHA256.lowercased(); self.fixtureSHA256 = fixtureSHA256.lowercased()
        self.attestationKeyIdentifier = attestationKeyIdentifier; self.attestationSignature = attestationSignature
        self.passed = passed; self.verifiedAt = verifiedAt
    }
}

public struct FilterRewriteAuthorization: Codable, Equatable, Sendable {
    public let frameworkIdentifier: String
    public let frameworkVersion: String?
    public let schemaIdentifier: String
    public let deviceVerified: Bool
    public let mayRewriteExistingFilter: Bool
    public let verificationRecord: E7FilterSchemaVerificationRecord?
    /// Static loader-filter rewriting does not hook dlopen or require a target-process
    /// runtime component. It is permitted only for the documented Substrate-style
    /// Bundles-only schema on frameworks whose loader contract is evidenced upstream.
    public var isAuthorizedForStaticRewrite: Bool {
        if deviceVerified, mayRewriteExistingFilter, let record = verificationRecord {
            return record.frameworkIdentifier == frameworkIdentifier && record.frameworkVersion == frameworkVersion &&
                record.schemaIdentifier == schemaIdentifier && record.passed && !record.deviceIdentifier.isEmpty &&
                Self.isSHA256(record.frameworkBinarySHA256) && Self.isSHA256(record.fixtureSHA256) &&
                !record.attestationKeyIdentifier.isEmpty && !record.attestationSignature.isEmpty &&
                record.observedRuntimeVersion == frameworkVersion
        }
        return !deviceVerified && mayRewriteExistingFilter &&
            schemaIdentifier == Self.documentedBundlesOnlySchema &&
            ["elleKit", "cydiaSubstrate"].contains(frameworkIdentifier)
    }

    /// Reports whether the supplied E7 device-attestation record is cryptographically and
    /// contextually valid. Static rewrite authorization remains a separate decision.
    public var hasValidDeviceAttestation: Bool {
        guard deviceVerified, mayRewriteExistingFilter, let record = verificationRecord else { return false }
        return record.frameworkIdentifier == frameworkIdentifier && record.frameworkVersion == frameworkVersion &&
            record.schemaIdentifier == schemaIdentifier && record.passed && !record.deviceIdentifier.isEmpty &&
            Self.isSHA256(record.frameworkBinarySHA256) && Self.isSHA256(record.fixtureSHA256) &&
            !record.attestationKeyIdentifier.isEmpty && !record.attestationSignature.isEmpty &&
            record.observedRuntimeVersion == frameworkVersion
    }

    public static let documentedBundlesOnlySchema = "substrate-filter-bundles-v1"

    public static func documentedStaticFilter(frameworkIdentifier: String) -> FilterRewriteAuthorization {
        FilterRewriteAuthorization(frameworkIdentifier: frameworkIdentifier, frameworkVersion: nil,
            schemaIdentifier: documentedBundlesOnlySchema, deviceVerified: false,
            mayRewriteExistingFilter: ["elleKit", "cydiaSubstrate"].contains(frameworkIdentifier))
    }

    init(frameworkIdentifier: String, frameworkVersion: String?, schemaIdentifier: String,
                deviceVerified: Bool, mayRewriteExistingFilter: Bool,
                verificationRecord: E7FilterSchemaVerificationRecord? = nil) {
        self.frameworkIdentifier = frameworkIdentifier
        self.frameworkVersion = frameworkVersion
        self.schemaIdentifier = schemaIdentifier
        self.deviceVerified = deviceVerified
        self.mayRewriteExistingFilter = mayRewriteExistingFilter
        self.verificationRecord = verificationRecord
    }
    private static func isSHA256(_ value: String) -> Bool {
        value.count == 64 && value.allSatisfy { $0.isHexDigit }
    }
    public static let unavailable = FilterRewriteAuthorization(frameworkIdentifier: "unknown", frameworkVersion: nil,
        schemaIdentifier: "unverified", deviceVerified: false, mayRewriteExistingFilter: false)
}

public struct FilterPlistInspection: Codable, Equatable, Sendable {
    public let sourceSHA256: String
    public let filterKeys: [String]
    public let hasBundlesPredicate: Bool
    public let hasOnlyBundlesPredicate: Bool
    public let originalFilterBundleIdentifiers: [String]
}

public struct FilterSynthesisInput: Codable, Equatable, Sendable {
    public let pluginIdentifier: String
    public let nativeBundleIdentifiers: [String]
    public let extendedBundleIdentifiers: [String]
    public let installedApplicationBundleIdentifiers: [String]
    public let policy: InventoryInjectionPolicy
    public let hasOnlyBundlesPredicate: Bool
    public let hasBundlesPredicate: Bool
    /// Original native allowlist recovered from a validated marker. Compiled targets may never widen it.
    public let originalFilterBundleIdentifiers: [String]
    public let rewriteAuthorization: FilterRewriteAuthorization

    public init(pluginIdentifier: String, nativeBundleIdentifiers: [String], extendedBundleIdentifiers: [String],
                installedApplicationBundleIdentifiers: [String], policy: InventoryInjectionPolicy,
                hasOnlyBundlesPredicate: Bool, hasBundlesPredicate: Bool,
                originalFilterBundleIdentifiers: [String] = [],
                rewriteAuthorization: FilterRewriteAuthorization = .unavailable) {
        self.pluginIdentifier = pluginIdentifier
        self.nativeBundleIdentifiers = nativeBundleIdentifiers
        self.extendedBundleIdentifiers = extendedBundleIdentifiers
        self.installedApplicationBundleIdentifiers = installedApplicationBundleIdentifiers
        self.policy = policy
        self.hasOnlyBundlesPredicate = hasOnlyBundlesPredicate
        self.hasBundlesPredicate = hasBundlesPredicate
        self.originalFilterBundleIdentifiers = originalFilterBundleIdentifiers
        self.rewriteAuthorization = rewriteAuthorization
    }
}

public struct FilterSynthesisDecision: Codable, Equatable, Sendable {
    public let pluginIdentifier: String
    public let enabledBundleIdentifiers: [String]
    public let excludedBundleIdentifiers: [String]
    public let globalEnabled: Bool
    public let diagnostics: [String]
}

public enum CompatibilityConfigurationError: Error, LocalizedError, Equatable {
    case unsupportedFilterSchema(String)
    case noFilterPlist(String)
    case unknownOwnership(String)
    case unverifiedPlugin(String)
    case noSupportedAssociation(String)
    case sourceChanged(String)
    case filterRewriteNotAuthorized(String)

    public var errorDescription: String? {
        switch self {
        case .unsupportedFilterSchema(let value): return "Filter 包含当前尚未安全支持的匹配维度，拒绝自动改写：\(value)"
        case .noFilterPlist(let value): return "插件没有可识别的 Filter Plist：\(value)"
        case .unknownOwnership(let value): return "插件安装归属未知，拒绝部署配置：\(value)"
        case .unverifiedPlugin(let value): return "插件库存证据未验证，拒绝部署配置：\(value)"
        case .noSupportedAssociation(let value): return "插件没有可用于配置的 APP 关联：\(value)"
        case .sourceChanged(let value): return "Filter Plist 在合成期间发生变化：\(value)"
        case .filterRewriteNotAuthorized(let value): return "当前注入框架/版本没有设备验证的 Filter Schema 改写授权：\(value)"
        }
    }
}

public struct CompatibilityConfigurationEngine: Sendable {
    public init() {}

    public func synthesize(_ input: FilterSynthesisInput) throws -> FilterSynthesisDecision {
        guard input.rewriteAuthorization.isAuthorizedForStaticRewrite else {
            throw CompatibilityConfigurationError.filterRewriteNotAuthorized(
                "\(input.rewriteAuthorization.frameworkIdentifier) / \(input.rewriteAuthorization.frameworkVersion ?? "版本未知") / \(input.rewriteAuthorization.schemaIdentifier)")
        }
        guard input.hasBundlesPredicate, input.hasOnlyBundlesPredicate else {
            throw CompatibilityConfigurationError.unsupportedFilterSchema(input.hasBundlesPredicate
                ? "除 Bundles 外还包含 Classes、Executables、Mode 或其他谓词"
                : "缺少 Filter.Bundles")
        }
        let installed = Set(input.installedApplicationBundleIdentifiers.map(Self.normalize))
        let native = Set(input.nativeBundleIdentifiers.map(Self.normalize))
        let extended = Set(input.extendedBundleIdentifiers.map(Self.normalize))
        let originalAllowlist = Set(input.originalFilterBundleIdentifiers.map(Self.normalize))
        let candidates = native.union(extended).intersection(installed).intersection(originalAllowlist)
        let global = input.policy.globalEnabled(pluginIdentifier: input.pluginIdentifier)
        // A globally disabled Package must compile to an empty native Bundles allowlist,
        // even when the inventory currently has no discoverable APP association.
        if global && candidates.isEmpty {
            throw CompatibilityConfigurationError.noSupportedAssociation(input.pluginIdentifier)
        }
        let enabled = global ? candidates.filter { bundle in
            input.policy.effectiveEnabled(pluginIdentifier: input.pluginIdentifier, bundleIdentifier: bundle)
        }.sorted() : []
        let excluded = candidates.subtracting(enabled).sorted()
        return FilterSynthesisDecision(pluginIdentifier: input.pluginIdentifier,
            enabledBundleIdentifiers: enabled, excludedBundleIdentifiers: excluded,
            globalEnabled: global,
            diagnostics: [
                "目标集合同时受原生 Filter.Bundles、库存关联和已安装 APP 三重约束；不会扩大插件原始允许范围。",
                "Package 全局开关是主闸；APP × Plugin 例外只在 Package 开启时生效。",
                "仅生成静态 Filter.Bundles allowlist；目标 APP 下次启动时由现有 Loader 重新读取，不使用 dlopen Hook。"
            ])
    }

    private static func normalize(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }
}

public struct PreparedFilterConfiguration: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(pluginIdentifier)|\(destinationPath)" }
    public let pluginIdentifier: String
    public let sourcePath: String
    public let destinationPath: String
    public let stagedArtifactPath: String
    public let sourceSHA256: String
    public let outputSHA256: String
    public let enabledBundleIdentifiers: [String]
    public let excludedBundleIdentifiers: [String]
}

public struct FilterConfigurationPreparationReport: Codable, Equatable, Sendable {
    public let prepared: [PreparedFilterConfiguration]
    public let diagnostics: [String]
}
