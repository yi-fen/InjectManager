import Foundation

public enum MachOObjectiveCMetadataKind: String, Codable, Sendable {
    case classObject, metaclassObject, categoryObject, protocolObject, classReference, selectorReference
}

public struct MachOObjectiveCMethodEvidence: Codable, Equatable, Sendable {
    public let selector: String?
    public let typeEncoding: String?
    public let implementationVMAddress: UInt64?
    public let isClassMethod: Bool
    public let isRelativeEntry: Bool
}

public struct MachOObjectiveCIvarEvidence: Codable, Equatable, Sendable {
    public let name: String
    public let typeEncoding: String?
    public let instanceOffset: UInt32?
    public let alignmentExponent: UInt32?
    public let size: UInt32?
}

public struct MachOObjectiveCPropertyEvidence: Codable, Equatable, Sendable {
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

public enum MachOObjectiveCProtocolMethodRequirement: String, Codable, Sendable {
    case requiredInstance, requiredClass, optionalInstance, optionalClass
}

public struct MachOObjectiveCProtocolMethodEvidence: Codable, Equatable, Sendable {
    public let requirement: MachOObjectiveCProtocolMethodRequirement
    public let selector: String?
    public let typeEncoding: String?
}

public struct MachOObjectiveCObjectEvidence: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(kind.rawValue):\(vmAddress.map(String.init) ?? "unknown")" }
    public let kind: MachOObjectiveCMetadataKind
    public let name: String?
    public let vmAddress: UInt64?
    public let section: String
    public let methods: [MachOObjectiveCMethodEvidence]
    public let superclassName: String?
    public let isMetaclass: Bool
    public let classROFlags: UInt32?
    public let instanceStart: UInt32?
    public let instanceSize: UInt32?
    public let ivars: [MachOObjectiveCIvarEvidence]
    public let properties: [MachOObjectiveCPropertyEvidence]
    public let diagnostics: [String]
    public var targetClassName: String? = nil
    public var adoptedProtocolNames: [String] = []
    public var inheritedProtocolNames: [String] = []
    public var protocolMethods: [MachOObjectiveCProtocolMethodEvidence] = []
    public var classProperties: [MachOObjectiveCPropertyEvidence] = []
}

public struct MachOObjectiveCMetadataReport: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let objects: [MachOObjectiveCObjectEvidence]
    public let sectionNames: [String]
    public let parsedClassCount: Int
    public let parsedCategoryCount: Int
    public let parsedProtocolCount: Int
    public let unresolvedPointerCount: Int
    public let diagnostics: [String]
}

/// Conservative on-disk Objective-C metadata reader. Every pointer slot is routed through the
/// exact-slot resolver: validated local absolute pointers and decoded chained rebases may be
/// consumed, while binds and unsupported/authenticated encodings remain unresolved. This type
/// does not emulate dyld provider selection, objc runtime realization, or PAC authentication.
public struct MachOObjectiveCMetadataAnalyzer: Sendable {
    public let maximumObjects: Int
    public let maximumMethodsPerList: Int
    public init(maximumObjects: Int = 100_000, maximumMethodsPerList: Int = 50_000) {
        self.maximumObjects = max(1, min(maximumObjects, 500_000)); self.maximumMethodsPerList = max(1, min(maximumMethodsPerList, 200_000))
    }

    private struct Section { let name: String; let address: UInt64; let size: UInt64; let offset: UInt64 }
    private struct Segment { let vm: UInt64; let vmSize: UInt64; let file: UInt64; let fileSize: UInt64 }
    private struct SliceLayout { let sections: [Section]; let segments: [Segment]; let little: Bool }

    public func analyze(data: Data, slice: MachOSliceDescriptor, sliceIndex: Int = 0, pointerEvidence: [MachOPointerSlotEvidence] = []) throws -> MachOObjectiveCMetadataReport {
        let layout = try parseLayout(data: data, slice: slice)
        let reader = Reader(data: data, base: slice.fileOffset, size: slice.fileSize, little: layout.little)
        var objects: [MachOObjectiveCObjectEvidence] = []
        var diagnostics: [String] = []
        var unresolved = 0
        let classSections = layout.sections.filter { $0.name == "__objc_classlist" || $0.name == "__objc_nlclslist" }
        let categorySections = layout.sections.filter { $0.name == "__objc_catlist" || $0.name == "__objc_nlcatlist" }
        let protocolSections = layout.sections.filter { $0.name == "__objc_protolist" }
        let classRefs = layout.sections.filter { $0.name == "__objc_classrefs" }
        let selectorRefs = layout.sections.filter { $0.name == "__objc_selrefs" }
        let abi = MachOObjectiveCClassABIDescriptor(is64Bit: slice.is64Bit)
        let protocolABI = MachOObjectiveCProtocolABIDescriptor(is64Bit: slice.is64Bit)
        let categoryABI = MachOObjectiveCCategoryABIDescriptor(is64Bit: slice.is64Bit)
        let pointerSize = abi.pointerSize

        func mapVM(_ vm: UInt64) -> UInt64? {
            let matches = layout.segments.filter { vm >= $0.vm && vm - $0.vm < $0.vmSize }
            guard matches.count == 1, let segment = matches.first else { return nil }
            let delta = vm - segment.vm
            guard delta < segment.fileSize else { return nil }
            let (offset, overflow) = segment.file.addingReportingOverflow(delta)
            return overflow ? nil : offset
        }
        let pointerResolver = MachOObjectiveCPointerResolver(evidence: pointerEvidence)
        func resolvedPointer(_ fileOffset: UInt64) -> UInt64? {
            guard let raw = try? reader.pointer(fileOffset, pointerSize) else { return nil }
            let slotVMs = layout.segments.compactMap { segment -> UInt64? in
                guard fileOffset >= segment.file, fileOffset - segment.file < segment.fileSize else { return nil }
                let delta = fileOffset - segment.file
                let (vm, overflow) = segment.vm.addingReportingOverflow(delta)
                return overflow ? nil : vm
            }
            guard slotVMs.count == 1, let slotVM = slotVMs.first else { return nil }
            let resolved = pointerResolver.resolve(rawValue: raw, slotVMAddress: slotVM,
                                                   absoluteTargetIsFileBacked: raw != 0 && mapVM(raw) != nil)
            switch resolved.source {
            case .absolute: return raw == 0 ? 0 : (mapVM(raw) != nil ? raw : nil)
            case .chainedRebase: return resolved.targetVMAddress
            case .chainedBind, .classicBind, .unresolved: return nil
            }
        }
        func readStringPointer(_ raw: UInt64) -> String? {
            guard raw != 0, let segment = layout.segments.first(where: { raw >= $0.vm && raw - $0.vm < $0.fileSize }),
                  let offset = mapVM(raw) else { return nil }
            let remaining = segment.fileSize - (raw - segment.vm)
            return try? reader.cString(offset, maximumBytes: min(4096, remaining))
        }
        func readPointer(_ vm: UInt64) -> UInt64? {
            guard let offset = mapVM(vm) else { return nil }
            return resolvedPointer(offset)
        }
        func methods(at vm: UInt64, classMethod: Bool) -> [MachOObjectiveCMethodEvidence] {
            guard vm != 0, let listOffset = mapVM(vm), let entsizeFlags = try? reader.u32(listOffset),
                  let count = try? reader.u32(listOffset + 4), count <= maximumMethodsPerList else { return [] }
            let relative = (entsizeFlags & 0x80000000) != 0
            let entrySize = UInt64(entsizeFlags & 0x0000ffff)
            let minimum: UInt64 = relative ? 12 : pointerSize * 3
            guard entrySize >= minimum, entrySize <= 4096, UInt64(count) <= slice.fileSize / max(1, entrySize) else { return [] }
            var result: [MachOObjectiveCMethodEvidence] = []
            for index in 0..<count {
                let entry = listOffset + 8 + UInt64(index) * entrySize
                if relative {
                    guard let nameDelta = try? reader.i32(entry), let typeDelta = try? reader.i32(entry + 4), let impDelta = try? reader.i32(entry + 8) else { break }
                    let entryVM = vm + 8 + UInt64(index) * entrySize
                    let nameVM = addSigned(vm: entryVM, delta: nameDelta)
                    let typeVM = addSigned(vm: entryVM + 4, delta: typeDelta)
                    let impVM = addSigned(vm: entryVM + 8, delta: impDelta)
                    let selector: String? = nameVM.flatMap { target in
                        if (target & 1) != 0 { return readStringPointer(target & ~UInt64(1)) }
                        guard let cell = mapVM(target), let indirect = resolvedPointer(cell) else { return nil }
                        return readStringPointer(indirect)
                    }
                    result.append(.init(selector: selector, typeEncoding: typeVM.flatMap(readStringPointer), implementationVMAddress: impVM, isClassMethod: classMethod, isRelativeEntry: true))
                } else {
                    guard let name = resolvedPointer(entry), let type = resolvedPointer(entry + pointerSize), let imp = resolvedPointer(entry + pointerSize * 2) else { break }
                    result.append(.init(selector: readStringPointer(name), typeEncoding: readStringPointer(type), implementationVMAddress: imp == 0 ? nil : imp, isClassMethod: classMethod, isRelativeEntry: false))
                }
            }
            return result
        }
        func resolveClassRO(_ classVM: UInt64) -> (vm: UInt64, offset: UInt64, name: String?, flags: UInt32?, instanceStart: UInt32?, instanceSize: UInt32?, methodsVM: UInt64?, protocolsVM: UInt64?, ivarsVM: UInt64?, propertiesVM: UInt64?)? {
            guard let classOffset = mapVM(classVM), let dataBits = resolvedPointer(classOffset + abi.classDataBitsOffset) else { return nil }
            // Only documented low data-bit flags are removed. High/PAC bits are not guessed.
            let roVM = dataBits & ~UInt64(0x7)
            guard let roOffset = mapVM(roVM), roOffset <= slice.fileSize else { return nil }
            let nameField = abi.classRONameOffset
            let methodsField = abi.classROBaseMethodsOffset
            let protocolsField = abi.classROProtocolsOffset
            let ivarsField = abi.classROIvarsOffset
            let propertiesField = abi.classROBasePropertiesOffset
            guard let nameRaw = resolvedPointer(roOffset + nameField) else { return nil }
            let flags = try? reader.u32(roOffset)
            let instanceStart = try? reader.u32(roOffset + 4)
            let instanceSize = try? reader.u32(roOffset + 8)
            let methodsRaw = resolvedPointer(roOffset + methodsField)
            let protocolsRaw = resolvedPointer(roOffset + protocolsField)
            let ivarsRaw = resolvedPointer(roOffset + ivarsField)
            let propertiesRaw = resolvedPointer(roOffset + propertiesField)
            return (roVM, roOffset, readStringPointer(nameRaw), flags, instanceStart, instanceSize,
                    methodsRaw.flatMap { $0 == 0 ? nil : $0 }, protocolsRaw.flatMap { $0 == 0 ? nil : $0 },
                    ivarsRaw.flatMap { $0 == 0 ? nil : $0 }, propertiesRaw.flatMap { $0 == 0 ? nil : $0 })
        }
        func parseIvars(_ listVM: UInt64?) -> [MachOObjectiveCIvarEvidence] {
            guard let listVM, let listOffset = mapVM(listVM), let encodedStride = try? reader.u32(listOffset),
                  let count = try? reader.u32(listOffset + 4), count <= maximumMethodsPerList else { return [] }
            let entrySize = UInt64(encodedStride & 0x0000fffc)
            let minimum = abi.ivarEntryMinimumSize
            let stride = entrySize == 0 ? minimum : entrySize
            guard stride >= minimum, stride <= 4096, UInt64(count) <= (slice.fileSize - min(slice.fileSize, listOffset)) / stride else { return [] }
            var result: [MachOObjectiveCIvarEvidence] = []
            for index in 0..<count {
                let entry = listOffset + 8 + UInt64(index) * stride
                guard let offsetCellRaw = resolvedPointer(entry), let nameRaw = resolvedPointer(entry + pointerSize),
                      let typeRaw = resolvedPointer(entry + pointerSize * 2), let name = readStringPointer(nameRaw) else { continue }
                let offsetCellVM = offsetCellRaw
                let instanceOffset = mapVM(offsetCellVM).flatMap { try? reader.u32($0) }
                let alignment = try? reader.u32(entry + pointerSize * 3)
                let size = try? reader.u32(entry + pointerSize * 3 + 4)
                result.append(.init(name: name, typeEncoding: readStringPointer(typeRaw), instanceOffset: instanceOffset, alignmentExponent: alignment, size: size))
            }
            return result
        }
        func parseProperties(_ listVM: UInt64?) -> [MachOObjectiveCPropertyEvidence] {
            guard let listVM, let listOffset = mapVM(listVM), let encodedStride = try? reader.u32(listOffset),
                  let count = try? reader.u32(listOffset + 4), count <= maximumMethodsPerList else { return [] }
            let encoded = UInt64(encodedStride & 0x0000fffc)
            let stride = encoded == 0 ? abi.propertyEntryMinimumSize : encoded
            guard stride >= pointerSize * 2, stride <= 4096, UInt64(count) <= (slice.fileSize - min(slice.fileSize, listOffset)) / stride else { return [] }
            var result: [MachOObjectiveCPropertyEvidence] = []
            for index in 0..<count {
                let entry = listOffset + 8 + UInt64(index) * stride
                guard let nameRaw = resolvedPointer(entry), let attrsRaw = resolvedPointer(entry + pointerSize),
                      let name = readStringPointer(nameRaw) else { continue }
                let attrs = readStringPointer(attrsRaw)
                let tokens = (attrs ?? "").split(separator: ",").map(String.init)
                func value(_ prefix: String) -> String? { tokens.first(where: { $0.hasPrefix(prefix) }).map { String($0.dropFirst(prefix.count)) } }
                result.append(.init(name: name, attributes: attrs, typeEncoding: value("T"), getterName: value("G"), setterName: value("S"),
                    isReadonly: tokens.contains("R"), isCopy: tokens.contains("C"), isRetain: tokens.contains("&"), isWeak: tokens.contains("W"),
                    isDynamic: tokens.contains("D"), backingIvarName: value("V")))
            }
            return result
        }
        func resolveClassName(_ classVM: UInt64) -> String? {
            guard let classOffset = mapVM(classVM),
                  let dataBits = resolvedPointer(classOffset + abi.classDataBitsOffset) else { return nil }
            let roVM = dataBits & ~UInt64(0x7)
            guard let roOffset = mapVM(roVM),
                  let nameRaw = resolvedPointer(roOffset + abi.classRONameOffset) else { return nil }
            return readStringPointer(nameRaw)
        }
        func protocolNames(at listVM: UInt64?) -> [String] {
            guard let listVM, let listOffset = mapVM(listVM),
                  let countRaw = resolvedPointer(listOffset),
                  countRaw <= UInt64(maximumObjects),
                  countRaw <= (slice.fileSize - min(slice.fileSize, listOffset)) / pointerSize else { return [] }
            var names: [String] = []
            for index in 0..<countRaw {
                let slot = listOffset + pointerSize + index * pointerSize
                guard let target = resolvedPointer(slot), target != 0,
                      let targetOffset = mapVM(target),
                      let nameRaw = resolvedPointer(targetOffset + pointerSize),
                      let name = readStringPointer(nameRaw) else { continue }
                names.append(name)
            }
            return names
        }
        func protocolAdvertises(_ fieldOffset: UInt64, base: UInt64) -> Bool {
            guard let serializedSize = try? reader.u32(base + protocolABI.sizeAndFlagsOffset) else { return false }
            return UInt64(serializedSize) >= fieldOffset + pointerSize
        }
        func protocolMethodEvidence(at protocolVM: UInt64) -> [MachOObjectiveCProtocolMethodEvidence] {
            guard let base = mapVM(protocolVM) else { return [] }
            let offsets: [(UInt64, MachOObjectiveCProtocolMethodRequirement)] = [
                (protocolABI.requiredInstanceMethodsOffset, .requiredInstance),
                (protocolABI.requiredClassMethodsOffset, .requiredClass),
                (protocolABI.optionalInstanceMethodsOffset, .optionalInstance),
                (protocolABI.optionalClassMethodsOffset, .optionalClass)
            ]
            var result: [MachOObjectiveCProtocolMethodEvidence] = []
            for (field, requirement) in offsets {
                guard protocolAdvertises(field, base: base),
                      let list = resolvedPointer(base + field), list != 0 else { continue }
                result += methods(at: list, classMethod: requirement == .requiredClass || requirement == .optionalClass).map {
                    .init(requirement: requirement, selector: $0.selector, typeEncoding: $0.typeEncoding)
                }
            }
            return result
        }
        func protocolProperties(at protocolVM: UInt64, classProperties: Bool) -> [MachOObjectiveCPropertyEvidence] {
            guard let base = mapVM(protocolVM) else { return [] }
            let field = classProperties ? protocolABI.classPropertiesOffset : protocolABI.instancePropertiesOffset
            guard protocolAdvertises(field, base: base),
                  let list = resolvedPointer(base + field), list != 0 else { return [] }
            return parseProperties(list)
        }
        func protocolInheritedNames(at protocolVM: UInt64) -> [String] {
            guard let base = mapVM(protocolVM),
                  let list = resolvedPointer(base + pointerSize * 2), list != 0 else { return [] }
            return protocolNames(at: list)
        }

        for section in classSections + categorySections + protocolSections {
            let kind: MachOObjectiveCMetadataKind = section.name.contains("class") ? .classObject : (section.name.contains("cat") ? .categoryObject : .protocolObject)
            let remainingCapacity = max(0, maximumObjects - objects.count)
            let count = min(section.size / pointerSize, UInt64(remainingCapacity))
            if count == 0 { continue }
            for index in 0..<count {
                let slot = section.offset + index * pointerSize
                guard let objectVM = resolvedPointer(slot), objectVM != 0, let objectOffset = mapVM(objectVM) else { unresolved += 1; continue }
                switch kind {
                case .classObject:
                    guard let classRO = resolveClassRO(objectVM) else { unresolved += 1; continue }
                    let isaRaw = resolvedPointer(objectOffset)
                    let superRaw = resolvedPointer(objectOffset + pointerSize)
                    let metaclassVM = isaRaw.flatMap { mapVM($0) == nil ? nil : $0 }
                    let superclassName: String? = superRaw.flatMap { raw in
                        guard let superOffset = mapVM(raw), let bits = resolvedPointer(superOffset + abi.classDataBitsOffset) else { return nil }
                        let roVM = bits & ~UInt64(0x7)
                        guard let roOffset = mapVM(roVM) else { return nil }
                        let nameField = abi.classRONameOffset
                        guard let nameRaw = resolvedPointer(roOffset + nameField) else { return nil }
                        return readStringPointer(nameRaw)
                    }
                    let instanceMethods = classRO.methodsVM.map { methods(at: $0, classMethod: false) } ?? []
                    let ivars = parseIvars(classRO.ivarsVM)
                    let properties = parseProperties(classRO.propertiesVM)
                    let adoptedProtocols = protocolNames(at: classRO.protocolsVM)
                    objects.append(.init(kind: .classObject, name: classRO.name, vmAddress: objectVM, section: section.name, methods: instanceMethods,
                        superclassName: superclassName, isMetaclass: false, classROFlags: classRO.flags, instanceStart: classRO.instanceStart,
                        instanceSize: classRO.instanceSize, ivars: ivars, properties: properties,
                        diagnostics: classRO.name == nil ? ["class name unresolved; pointer may require chained/PAC/shared-cache resolution"] : [],
                        adoptedProtocolNames: adoptedProtocols))
                    if classRO.name == nil { unresolved += 1 }
                    if let metaclassVM, let metaRO = resolveClassRO(metaclassVM) {
                        let classMethods = metaRO.methodsVM.map { methods(at: $0, classMethod: true) } ?? []
                        objects.append(.init(kind: .metaclassObject, name: classRO.name, vmAddress: metaclassVM, section: section.name,
                            methods: classMethods, superclassName: nil, isMetaclass: true, classROFlags: metaRO.flags,
                            instanceStart: metaRO.instanceStart, instanceSize: metaRO.instanceSize, ivars: [], properties: [],
                            diagnostics: metaRO.name == nil ? ["metaclass name unresolved"] : []))
                    } else { unresolved += 1 }
                case .categoryObject:
                    let namePointer = resolvedPointer(objectOffset)
                    let targetClassPointer = resolvedPointer(objectOffset + categoryABI.targetClassOffset)
                    let instancePointer = resolvedPointer(objectOffset + categoryABI.instanceMethodsOffset)
                    let classPointer = resolvedPointer(objectOffset + categoryABI.classMethodsOffset)
                    let protocolsPointer = resolvedPointer(objectOffset + categoryABI.protocolsOffset)
                    let propertiesPointer = resolvedPointer(objectOffset + categoryABI.instancePropertiesOffset)
                    let classPropertiesPointer = resolvedPointer(objectOffset + categoryABI.classPropertiesOffset)
                    let name = namePointer.flatMap(readStringPointer)
                    let targetName = targetClassPointer.flatMap { $0 == 0 ? nil : resolveClassName($0) }
                    let values = (instancePointer.map { methods(at: $0, classMethod: false) } ?? []) + (classPointer.map { methods(at: $0, classMethod: true) } ?? [])
                    let properties = propertiesPointer.flatMap { $0 == 0 ? nil : parseProperties($0) } ?? []
                    let classProperties = classPropertiesPointer.flatMap { $0 == 0 ? nil : parseProperties($0) } ?? []
                    var categoryDiagnostics: [String] = []
                    if name == nil { categoryDiagnostics.append("category name pointer unresolved") }
                    if targetName == nil { categoryDiagnostics.append("category target class unresolved; external bind/chained/shared-cache resolution not applied") }
                    objects.append(.init(kind: kind, name: name, vmAddress: objectVM, section: section.name, methods: values,
                        superclassName: nil, isMetaclass: false, classROFlags: nil, instanceStart: nil, instanceSize: nil, ivars: [], properties: properties,
                        diagnostics: categoryDiagnostics, targetClassName: targetName,
                        adoptedProtocolNames: protocolNames(at: protocolsPointer ?? 0), inheritedProtocolNames: [], protocolMethods: [], classProperties: classProperties))
                    if name == nil || targetName == nil { unresolved += 1 }
                case .protocolObject:
                    let namePointer = resolvedPointer(objectOffset + protocolABI.nameOffset)
                    let name = namePointer.flatMap(readStringPointer)
                    let inherited = protocolInheritedNames(at: objectVM)
                    let methods = protocolMethodEvidence(at: objectVM)
                    let properties = protocolProperties(at: objectVM, classProperties: false)
                    let classProperties = protocolProperties(at: objectVM, classProperties: true)
                    var protocolDiagnostics: [String] = []
                    if name == nil { protocolDiagnostics.append("protocol name pointer unresolved; protocol ABI is version-sensitive") }
                    objects.append(.init(kind: kind, name: name, vmAddress: objectVM, section: section.name, methods: [],
                        superclassName: nil, isMetaclass: false, classROFlags: nil, instanceStart: nil, instanceSize: nil, ivars: [], properties: properties,
                        diagnostics: protocolDiagnostics, targetClassName: nil, adoptedProtocolNames: [], inheritedProtocolNames: inherited,
                        protocolMethods: methods, classProperties: classProperties))
                    if name == nil { unresolved += 1 }
                default: break
                }
            }
        }
        for section in classRefs + selectorRefs {
            let kind: MachOObjectiveCMetadataKind = section.name == "__objc_classrefs" ? .classReference : .selectorReference
            let remainingCapacity = max(0, maximumObjects - objects.count)
            let count = min(section.size / pointerSize, UInt64(remainingCapacity))
            for index in 0..<count {
                let slot = section.offset + index * pointerSize
                guard let raw = resolvedPointer(slot), raw != 0 else { continue }
                let name = readStringPointer(raw) ?? mapVM(raw).flatMap { try? reader.cString($0) }
                objects.append(.init(kind: kind, name: name, vmAddress: raw, section: section.name, methods: [], superclassName: nil,
                    isMetaclass: false, classROFlags: nil, instanceStart: nil, instanceSize: nil, ivars: [], properties: [],
                    diagnostics: name == nil ? ["reference target unresolved"] : []))
                if name == nil { unresolved += 1 }
            }
        }
        if classSections.isEmpty && categorySections.isEmpty && protocolSections.isEmpty {
            diagnostics.append("No Objective-C class/category/protocol list sections found in this slice.")
        }
        if unresolved > 0 { diagnostics.append("\(unresolved) Objective-C pointer(s) remain unresolved after exact-slot chained/classic-bind evidence and validated local absolute-pointer resolution.") }
        let ivarCount = objects.reduce(0) { $0 + $1.ivars.count }
        let propertyCount = objects.reduce(0) { $0 + $1.properties.count }
        diagnostics.append("Build26 static inventory: metaclasses=\(objects.filter { $0.kind == .metaclassObject }.count), ivars=\(ivarCount), properties=\(propertyCount).")
        diagnostics.append("Static metadata only: exact-slot chained rebase evidence is consumed; chained/classic binds remain provider references, not fabricated addresses. No runtime class realization, category attachment order, selector registration, PAC authentication, or dyld shared-cache ownership is inferred.")
        return .init(schemaVersion: 1, objects: objects, sectionNames: layout.sections.map(\.name).sorted(),
                     parsedClassCount: objects.filter { $0.kind == .classObject }.count,
                     parsedCategoryCount: objects.filter { $0.kind == .categoryObject }.count,
                     parsedProtocolCount: objects.filter { $0.kind == .protocolObject }.count,
                     unresolvedPointerCount: unresolved, diagnostics: diagnostics)
    }

    private func parseLayout(data: Data, slice: MachOSliceDescriptor) throws -> SliceLayout {
        let r = Reader(data: data, base: slice.fileOffset, size: slice.fileSize, little: true)
        let header: UInt64 = slice.is64Bit ? 32 : 28
        let ncmds = try r.u32(16), commandBytes = UInt64(try r.u32(20))
        guard ncmds <= 65_536, header <= slice.fileSize, commandBytes <= slice.fileSize - header else { throw MachOParseError.invalid("Objective-C load command bounds") }
        var cursor = header, sections: [Section] = [], segments: [Segment] = []
        for _ in 0..<ncmds {
            let cmd = try r.u32(cursor), size = UInt64(try r.u32(cursor + 4))
            guard size >= 8, size <= header + commandBytes - cursor else { throw MachOParseError.invalid("Objective-C load command size") }
            if (slice.is64Bit && cmd == 0x19) || (!slice.is64Bit && cmd == 0x1) {
                let is64 = cmd == 0x19, fixed: UInt64 = is64 ? 72 : 56
                guard size >= fixed else { throw MachOParseError.invalid("segment command truncated") }
                let vm = is64 ? try r.u64(cursor + 24) : UInt64(try r.u32(cursor + 24))
                let vmSize = is64 ? try r.u64(cursor + 32) : UInt64(try r.u32(cursor + 28))
                let file = is64 ? try r.u64(cursor + 40) : UInt64(try r.u32(cursor + 32))
                let fileSize = is64 ? try r.u64(cursor + 48) : UInt64(try r.u32(cursor + 36))
                guard file <= slice.fileSize, fileSize <= slice.fileSize - file else { throw MachOParseError.invalid("segment file range") }
                segments.append(.init(vm: vm, vmSize: vmSize, file: file, fileSize: fileSize))
                let count = try r.u32(cursor + (is64 ? 64 : 48))
                let sectionSize: UInt64 = is64 ? 80 : 68
                guard UInt64(count) <= (size - fixed) / sectionSize else { throw MachOParseError.invalid("section table bounds") }
                for index in 0..<count {
                    let p = cursor + fixed + UInt64(index) * sectionSize
                    let name = try r.fixedString(p, 16)
                    let address = is64 ? try r.u64(p + 32) : UInt64(try r.u32(p + 32))
                    let length = is64 ? try r.u64(p + 40) : UInt64(try r.u32(p + 36))
                    let offset = UInt64(try r.u32(p + (is64 ? 48 : 40)))
                    if offset <= slice.fileSize, length <= slice.fileSize - offset { sections.append(.init(name: name, address: address, size: length, offset: offset)) }
                }
            }
            cursor += size
        }
        return .init(sections: sections, segments: segments, little: true)
    }

    private func addSigned(vm: UInt64, delta: Int32) -> UInt64? {
        if delta >= 0 { let (v, o) = vm.addingReportingOverflow(UInt64(delta)); return o ? nil : v }
        let (v, o) = vm.subtractingReportingOverflow(UInt64(-Int64(delta))); return o ? nil : v
    }

    private struct Reader {
        let data: Data; let base: UInt64; let size: UInt64; let little: Bool
        func bytes(_ offset: UInt64, _ count: UInt64) throws -> [UInt8] {
            guard offset <= size, count <= size - offset else { throw MachOParseError.invalid("Objective-C read outside slice") }
            let start = base + offset
            guard start <= UInt64(Int.max), count <= UInt64(Int.max) else { throw MachOParseError.invalid("Objective-C offset overflow") }
            return Array(data[Int(start)..<Int(start + count)])
        }
        func u8(_ o: UInt64) throws -> UInt8 { try bytes(o, 1)[0] }
        func u16(_ o: UInt64) throws -> UInt16 { let b = try bytes(o, 2); let x = UInt16(b[0]) | UInt16(b[1]) << 8; return little ? x : x.byteSwapped }
        func u32(_ o: UInt64) throws -> UInt32 { let b = try bytes(o, 4); let x = UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24; return little ? x : x.byteSwapped }
        func i32(_ o: UInt64) throws -> Int32 { Int32(bitPattern: try u32(o)) }
        func u64(_ o: UInt64) throws -> UInt64 { let b = try bytes(o, 8); var x: UInt64 = 0; for i in 0..<8 { x |= UInt64(b[i]) << (i * 8) }; return little ? x : x.byteSwapped }
        func pointer(_ o: UInt64, _ width: UInt64) throws -> UInt64 { width == 8 ? try u64(o) : UInt64(try u32(o)) }
        func fixedString(_ o: UInt64, _ n: UInt64) throws -> String { String(decoding: try bytes(o, n).prefix { $0 != 0 }, as: UTF8.self) }
        func cString(_ o: UInt64, maximumBytes: UInt64 = 4096) throws -> String { let raw = try bytes(o, min(maximumBytes, size - o)); guard let end = raw.firstIndex(of: 0) else { throw MachOParseError.invalid("unterminated Objective-C string") }; guard let value = String(bytes: raw[..<end], encoding: .utf8) else { throw MachOParseError.invalid("invalid Objective-C UTF-8") }; return value }
    }
}
