import Foundation

/// Shared infrastructure implementation consumed through Application by E1-E5. It is deliberately business-neutral.
public struct DefaultBinaryIntelligenceCore: BinaryIntelligenceCorePort, DyldSharedCacheAdvancedIntelligencePort, Sendable {
    public static let analyzerVersion = "injectmanager-binary-core/0.3.1"
    private static let implemented: Set<BinaryAnalysisCapability> =
        BinaryIntelligenceCapabilityCatalog.machOCanonicalCapabilities
            .union([.objectiveCSections, .objectiveCMetadata])
    private let machO: any MachOSliceAnalyzing
    private let cache: any BinaryEvidenceFactsCaching
    private let objectiveC = ObjectiveCSectionEvidenceAnalyzer()

    public init(machO: any MachOSliceAnalyzing = DefaultMachOSliceAnalyzer()) {
        self.machO = machO
        self.cache = InMemoryBinaryEvidenceFactsCache()
    }

    init(machO: any MachOSliceAnalyzing, cache: any BinaryEvidenceFactsCaching) {
        self.machO = machO; self.cache = cache
    }

    public func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        func checkDeadline() throws {
            if let deadline = request.analysisDeadline, Date() > deadline {
                throw BinaryIntelligenceError.policyRejected("BIC analysis exceeded its cooperative execution deadline.")
            }
        }
        try checkDeadline()
        let contentDigest = SHA256Hasher.hash(request.data)
        if let expected = request.expectedSHA256, expected != contentDigest {
            throw BinaryIntelligenceError.integrityMismatch(expected: expected, actual: contentDigest)
        }
        let cacheKey = "\(contentDigest)|\(request.requestedCapabilities.map(\.rawValue).sorted().joined(separator: ","))|\(Self.analyzerVersion)"
        let facts: BinaryEvidenceFacts
        if let cached = await cache.value(for: cacheKey) {
            facts = cached
        } else {
            let summary: MachOSliceAnalysisSummary
            do { summary = try await machO.analyze(data: request.data) }
            catch let error as MachOParseError { throw BinaryIntelligenceError.malformedInput(error.localizedDescription) }
            catch { throw BinaryIntelligenceError.malformedInput(String(describing: error)) }

            try checkDeadline()
            let wantsLinkEdit = request.requestedCapabilities.contains(.linkEdit) || request.requestedCapabilities.contains(.symbolTable) || request.requestedCapabilities.contains(.exports) || request.requestedCapabilities.contains(.binds) || request.requestedCapabilities.contains(.objectiveCMetadata) || request.requestedCapabilities.contains(.chainedFixups)
            var analysisDiagnostics: [String] = summary.diagnostics
            var linkEditReport: MachOLinkEditEvidenceReport?
            if wantsLinkEdit {
                do { linkEditReport = try MachOLinkEditEvidenceAnalyzer().analyze(data: request.data, slices: summary.slices) }
                catch { analysisDiagnostics.append("LinkEdit analysis unavailable: \(error)") }
            }
            try checkDeadline()
            var chainedBySlice: [Int: MachOChainedPointerResolutionReport] = [:]
            var chainedFailureCount = 0
            if request.requestedCapabilities.contains(.chainedFixups) {
                for (index, slice) in summary.slices.enumerated() where slice.hasChainedFixups {
                    do {
                        chainedBySlice[index] = try MachOChainedPointerResolutionAnalyzer().analyze(data: request.data, slice: slice, classicBinds: linkEditReport?.slices[safe: index]?.binds ?? [])
                    } catch {
                        chainedFailureCount += 1
                        analysisDiagnostics.append("Chained-fixup analysis unavailable for slice \(index): \(error)")
                    }
                }
            }
            try checkDeadline()
            let slices = summary.slices.enumerated().map { index, slice in
                let objc = objectiveC.analyze(architecture: slice.architecture, sectionIdentities: slice.sectionNames)
                var objcMetadata: ObjectiveCMetadataEvidence?
                if request.requestedCapabilities.contains(.objectiveCMetadata) {
                    let pointerEvidence = chainedBySlice[index]?.pointers ?? []
                    do {
                        let report = try MachOObjectiveCMetadataAnalyzer().analyze(data: request.data, slice: slice, sliceIndex: index, pointerEvidence: pointerEvidence)
                        objcMetadata = ObjectiveCMetadataEvidence(parsedClassCount: report.parsedClassCount,
                            parsedCategoryCount: report.parsedCategoryCount, parsedProtocolCount: report.parsedProtocolCount,
                            unresolvedPointerCount: report.unresolvedPointerCount,
                            objects: report.objects.map { object in
                                BinaryObjectiveCObjectEvidence(kind: object.kind.rawValue, name: object.name,
                                    vmAddress: object.vmAddress, section: object.section,
                                    methods: object.methods.map { .init(selector: $0.selector, typeEncoding: $0.typeEncoding,
                                        implementationVMAddress: $0.implementationVMAddress, isClassMethod: $0.isClassMethod,
                                        isRelativeEntry: $0.isRelativeEntry) }, superclassName: object.superclassName,
                                    isMetaclass: object.isMetaclass, classROFlags: object.classROFlags,
                                    instanceStart: object.instanceStart, instanceSize: object.instanceSize,
                                    ivars: object.ivars.map { .init(name: $0.name, typeEncoding: $0.typeEncoding,
                                        instanceOffset: $0.instanceOffset, alignmentExponent: $0.alignmentExponent, size: $0.size) },
                                    properties: object.properties.map { property in
                                        .init(name: property.name, attributes: property.attributes, typeEncoding: property.typeEncoding,
                                            getterName: property.getterName, setterName: property.setterName,
                                            isReadonly: property.isReadonly, isCopy: property.isCopy, isRetain: property.isRetain,
                                            isWeak: property.isWeak, isDynamic: property.isDynamic, backingIvarName: property.backingIvarName)
                                    }, targetClassName: object.targetClassName, adoptedProtocolNames: object.adoptedProtocolNames,
                                    inheritedProtocolNames: object.inheritedProtocolNames,
                                    protocolMethods: object.protocolMethods.map { .init(requirement: $0.requirement.rawValue,
                                        selector: $0.selector, typeEncoding: $0.typeEncoding) },
                                    classProperties: object.classProperties.map { property in
                                        .init(name: property.name, attributes: property.attributes, typeEncoding: property.typeEncoding,
                                            getterName: property.getterName, setterName: property.setterName,
                                            isReadonly: property.isReadonly, isCopy: property.isCopy, isRetain: property.isRetain,
                                            isWeak: property.isWeak, isDynamic: property.isDynamic, backingIvarName: property.backingIvarName)
                                    }, diagnostics: object.diagnostics)
                            }, diagnostics: report.diagnostics)
                    } catch {
                        analysisDiagnostics.append("Objective-C metadata analysis unavailable for slice \(index): \(error)")
                    }
                }
                let linkSlice = linkEditReport?.slices[safe: index]
                let linkEvidence = linkSlice.map { item in
                    BinaryLinkEditEvidence(symbols: item.symbols.map { .init(index: $0.index, name: $0.name,
                            value: $0.value, isExternal: $0.isExternal, isUndefined: $0.isUndefined) },
                        exports: item.exports.map { .init(name: $0.name, flags: $0.flags, address: $0.address,
                            reexportOrdinal: $0.reexportOrdinal, importedName: $0.importedName, resolver: $0.resolver) },
                        binds: item.binds.map { .init(stream: $0.stream, symbol: $0.symbol,
                            libraryOrdinal: $0.libraryOrdinal, addend: $0.addend, vmAddress: $0.vmAddress,
                            fileOffset: $0.fileOffset, weakImport: $0.weakImport) },
                        chainedImportCount: item.chainedFixups?.imports.count ?? 0,
                        chainedPointers: (chainedBySlice[index]?.pointers ?? []).map { pointer in
                            .init(slotVMAddress: pointer.slotVMAddress, slotFileOffset: pointer.slotFileOffset,
                                rawValue: pointer.rawValue, source: pointer.source.rawValue, pointerFormat: pointer.pointerFormat,
                                targetVMAddress: pointer.targetVMAddress, importOrdinal: pointer.importOrdinal,
                                symbolName: pointer.symbolName, libraryOrdinal: pointer.libraryOrdinal,
                                weakImport: pointer.weakImport, addend: pointer.addend,
                                isAuthenticated: pointer.isAuthenticated, authenticationKey: pointer.authenticationKey,
                                diversity: pointer.diversity, addressDiversity: pointer.addressDiversity,
                                diagnostics: pointer.diagnostics)
                        }, diagnostics: item.diagnostics)
                }
                return BinarySliceEvidence(architecture: slice.architecture, cpuType: slice.cpuType,
                    cpuSubtype: slice.cpuSubtype, fileType: slice.fileType, is64Bit: slice.is64Bit,
                    uuid: slice.uuid, installName: slice.installName, dylibTimestamp: slice.dylibTimestamp,
                    dylibCurrentVersion: slice.dylibCurrentVersion, dylibCompatibilityVersion: slice.dylibCompatibilityVersion,
                    sourceVersion: slice.sourceVersion, platform: slice.platform, minimumOS: slice.minimumOS,
                    dependencies: slice.dependencies, runpaths: slice.rpaths, sections: slice.sectionNames,
                    objectiveC: objc, hasExportsTrie: slice.hasExportsTrie, hasChainedFixups: slice.hasChainedFixups,
                    objectiveCMetadata: objcMetadata, linkEdit: linkEvidence)
            }
            var available = request.requestedCapabilities.intersection(Self.implemented)
            var unavailable = request.requestedCapabilities.subtracting(Self.implemented)
            if wantsLinkEdit && linkEditReport == nil {
                available.subtract([.linkEdit, .symbolTable, .exports, .binds])
                unavailable.formUnion(request.requestedCapabilities.intersection([.linkEdit, .symbolTable, .exports, .binds]))
            }
            if request.requestedCapabilities.contains(.objectiveCMetadata), slices.contains(where: { $0.objectiveCMetadata == nil }) {
                available.remove(.objectiveCMetadata); unavailable.insert(.objectiveCMetadata)
            }
            if request.requestedCapabilities.contains(.chainedFixups), chainedFailureCount > 0 {
                available.remove(.chainedFixups); unavailable.insert(.chainedFixups)
            }
            try checkDeadline()
            facts = BinaryEvidenceFacts(sliceCount: summary.sliceCount, architectures: summary.architectures,
                isUniversal: summary.isUniversal, slices: slices, diagnostics: analysisDiagnostics + (linkEditReport?.diagnostics ?? []),
                availableCapabilities: available, unavailableCapabilities: unavailable)
            await cache.insert(facts, for: cacheKey)
        }
        try checkDeadline()
        return BinaryEvidenceReport(schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            inputID: request.inputID, relativePath: request.relativePath, byteCount: UInt64(request.data.count),
            contentSHA256: contentDigest, origin: .fileBytes, confidence: .observed,
            sliceCount: facts.sliceCount, architectures: facts.architectures,
            isUniversal: facts.isUniversal, slices: facts.slices, diagnostics: facts.diagnostics,
            analyzerVersion: Self.analyzerVersion, availableCapabilities: facts.availableCapabilities,
            unavailableCapabilities: facts.unavailableCapabilities)
    }

    public func analyzeSharedCache(_ request: DyldSharedCacheAnalysisRequest) async throws -> DyldSharedCacheEvidenceReport {
        if let deadline = request.analysisDeadline, Date() > deadline {
            throw BinaryIntelligenceError.policyRejected("dyld Shared Cache analysis exceeded its cooperative execution deadline.")
        }
        let report = try DyldSharedCacheHeaderAnalyzer().analyze(request)
        if let deadline = request.analysisDeadline, Date() > deadline {
            throw BinaryIntelligenceError.policyRejected("dyld Shared Cache analysis exceeded its cooperative execution deadline.")
        }
        return report
    }

    public func decodeSubcacheEntries(_ data: Data, profile: CoreDyldSubcacheLayoutProfile = .observed21A350) throws -> [CoreDyldSubcacheEntryEvidence] {
        try DyldSharedCacheAdvancedAnalyzer.decodeSubcacheEntries(data, profile: profile)
    }
    public func decodeSlideInfo(_ data: Data, fileOffset: UInt64, fileSize: UInt64) throws -> CoreDyldSlideInfoEvidence {
        try DyldSharedCacheAdvancedAnalyzer.decodeSlideInfo(data, fileOffset: fileOffset, fileSize: fileSize)
    }
    public func resolveArm64ePage(_ info: CoreDyldSlideInfoEvidence, pageIndex: Int, pageVMAddress: UInt64, pageBytes: Data, maximumHops: Int? = nil) throws -> [CoreDyldSlidePointerEvidence] {
        try DyldSharedCacheAdvancedAnalyzer.resolveArm64ePage(info, pageIndex: pageIndex, pageVMAddress: pageVMAddress, pageBytes: pageBytes, maximumHops: maximumHops)
    }
    public func decodeCacheMember(_ data: Data, expectedUUID: UUID, fileName: String, kind: CoreDyldCacheMemberEvidence.Kind) throws -> CoreDyldCacheMemberEvidence {
        try DyldSharedCacheOwnershipAnalyzer.decodeMember(data, expectedUUID: expectedUUID, fileName: fileName, kind: kind)
    }
    public func auditSubcacheSet(main: CoreDyldCacheMemberEvidence, entries: [CoreDyldSubcacheEntryEvidence], members: [CoreDyldCacheMemberEvidence], symbolFileUUID: UUID? = nil) -> CoreDyldSubcacheSetAuditEvidence {
        DyldSharedCacheAdvancedAnalyzer.auditMemberSet(main: main, entries: entries, members: members, symbolFileUUID: symbolFileUUID)
    }
    public func verifyPointerOwnership(slotVMAddress: UInt64, rawValue: UInt64, targetVMAddress: UInt64?, expectedSourceMemberUUID: UUID, members: [CoreDyldCacheMemberEvidence], memberData: [UUID: Data], expectedMemberSHA256: [UUID: String]) -> CoreDyldPointerOwnershipEvidence {
        DyldSharedCacheOwnershipAnalyzer.verifyPointer(slotVMAddress: slotVMAddress, rawValue: rawValue, targetVMAddress: targetVMAddress, expectedSourceMemberUUID: expectedSourceMemberUUID, members: members, memberData: memberData, expectedMemberSHA256: expectedMemberSHA256)
    }
}

private extension Array {
    subscript(safe index: Int) -> Element? { indices.contains(index) ? self[index] : nil }

}
