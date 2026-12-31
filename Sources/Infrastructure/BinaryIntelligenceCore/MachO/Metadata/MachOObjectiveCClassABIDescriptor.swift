import Foundation

/// Disk-visible objc2 class layout descriptor. This describes serialized Mach-O metadata only;
/// it does not model runtime class_rw_t realization or authenticated pointer semantics.
public struct MachOObjectiveCClassABIDescriptor: Equatable, Sendable {
    public enum ABI: String, Codable, Sendable { case objc2_32, objc2_64 }

    public let abi: ABI
    public var pointerSize: UInt64 { abi == .objc2_64 ? 8 : 4 }
    public var classIsaOffset: UInt64 { 0 }
    public var classSuperclassOffset: UInt64 { pointerSize }
    public var classDataBitsOffset: UInt64 { pointerSize * 4 }
    public var classROFlagsOffset: UInt64 { 0 }
    public var classROInstanceStartOffset: UInt64 { 4 }
    public var classROInstanceSizeOffset: UInt64 { 8 }
    public var classRONameOffset: UInt64 { abi == .objc2_64 ? 24 : 16 }
    public var classROBaseMethodsOffset: UInt64 { abi == .objc2_64 ? 32 : 20 }
    public var classROProtocolsOffset: UInt64 { abi == .objc2_64 ? 40 : 24 }
    public var classROIvarsOffset: UInt64 { abi == .objc2_64 ? 48 : 28 }
    public var classROBasePropertiesOffset: UInt64 { abi == .objc2_64 ? 64 : 36 }
    public var ivarEntryMinimumSize: UInt64 { pointerSize * 3 + 8 }
    public var propertyEntryMinimumSize: UInt64 { pointerSize * 2 }

    public init(is64Bit: Bool) { abi = is64Bit ? .objc2_64 : .objc2_32 }
}

/// Serialized objc2 protocol_t layout. The size/flags word is not a pointer field;
/// optional trailing fields must only be consumed when the recorded protocol size permits it.
public struct MachOObjectiveCProtocolABIDescriptor: Equatable, Sendable {
    public let pointerSize: UInt64
    public var isaOffset: UInt64 { 0 }
    public var nameOffset: UInt64 { pointerSize }
    public var inheritedProtocolsOffset: UInt64 { pointerSize * 2 }
    public var requiredInstanceMethodsOffset: UInt64 { pointerSize * 3 }
    public var requiredClassMethodsOffset: UInt64 { pointerSize * 4 }
    public var optionalInstanceMethodsOffset: UInt64 { pointerSize * 5 }
    public var optionalClassMethodsOffset: UInt64 { pointerSize * 6 }
    public var instancePropertiesOffset: UInt64 { pointerSize * 7 }
    public var sizeAndFlagsOffset: UInt64 { pointerSize * 8 }
    public var extendedMethodTypesOffset: UInt64 { pointerSize * 9 }
    public var demangledNameOffset: UInt64 { pointerSize * 10 }
    public var classPropertiesOffset: UInt64 { pointerSize * 11 }
    public init(is64Bit: Bool) { pointerSize = is64Bit ? 8 : 4 }
}

/// Serialized category_t layout. classProperties is an appended field in newer objc2 ABI.
public struct MachOObjectiveCCategoryABIDescriptor: Equatable, Sendable {
    public let pointerSize: UInt64
    public var nameOffset: UInt64 { 0 }
    public var targetClassOffset: UInt64 { pointerSize }
    public var instanceMethodsOffset: UInt64 { pointerSize * 2 }
    public var classMethodsOffset: UInt64 { pointerSize * 3 }
    public var protocolsOffset: UInt64 { pointerSize * 4 }
    public var instancePropertiesOffset: UInt64 { pointerSize * 5 }
    public var classPropertiesOffset: UInt64 { pointerSize * 6 }
    public var legacySize: UInt64 { pointerSize * 6 }
    public var extendedSize: UInt64 { pointerSize * 7 }
    public init(is64Bit: Bool) { pointerSize = is64Bit ? 8 : 4 }
}
