import Foundation

public struct MachONListEvidence: Codable, Equatable, Sendable {
    public let index: UInt32; public let name: String; public let type: UInt8
    public let section: UInt8; public let description: UInt16; public let value: UInt64
    public var isExternal: Bool { type & 0x01 != 0 }
    public var isUndefined: Bool { type & 0x0e == 0 }
}
public struct MachODYSYMTABTableEvidence: Codable, Equatable, Sendable {
    public let kind: String; public let fileOffset: UInt32; public let count: UInt32; public let entrySize: UInt32
}
public struct MachODYSYMTABRecordEvidence: Codable, Equatable, Sendable {
    public let kind: String; public let index: UInt32; public let fields: [String: UInt64]; public let symbolName: String?
}
public struct MachODYSYMTABEvidence: Codable, Equatable, Sendable {
    public let localSymbols: Range<UInt32>; public let externalDefinedSymbols: Range<UInt32>; public let undefinedSymbols: Range<UInt32>
    public let tables: [MachODYSYMTABTableEvidence]; public let records: [MachODYSYMTABRecordEvidence]
}
public struct MachOExportEvidence: Codable, Equatable, Sendable {
    public let name: String; public let flags: UInt64; public let address: UInt64?
    public let reexportOrdinal: UInt64?; public let importedName: String?; public let resolver: UInt64?
}
public struct MachOBindEvidence: Codable, Equatable, Sendable {
    public let stream: String; public let opcodeOffset: UInt32; public let symbol: String
    public let libraryOrdinal: Int64; public let bindType: UInt8; public let addend: Int64
    public let segmentIndex: UInt32?; public let segmentOffset: UInt64?; public let vmAddress: UInt64?; public let fileOffset: UInt64?
    public let weakImport: Bool
}
public struct MachOChainedImportEvidence: Codable, Equatable, Sendable {
    public let index: UInt32; public let libraryOrdinal: Int32; public let weakImport: Bool
    public let symbolName: String?; public let addend: Int64
}
public struct MachOChainedFixupsHeaderEvidence: Codable, Equatable, Sendable {
    public let version: UInt32; public let startsOffset: UInt32; public let importsOffset: UInt32
    public let symbolsOffset: UInt32; public let importsCount: UInt32; public let importsFormat: UInt32
    public let symbolsFormat: UInt32; public let imports: [MachOChainedImportEvidence]
    public let diagnostics: [String]
}
public struct MachOSliceLinkEditEvidence: Codable, Equatable, Sendable {
    public let sliceIndex: Int; public let dysymtab: MachODYSYMTABEvidence?; public let symbols: [MachONListEvidence]
    public let exports: [MachOExportEvidence]; public let binds: [MachOBindEvidence]
    public let chainedFixups: MachOChainedFixupsHeaderEvidence?; public let diagnostics: [String]
}
public struct MachOLinkEditEvidenceReport: Codable, Equatable, Sendable {
    public let schemaVersion: Int; public let slices: [MachOSliceLinkEditEvidence]
    public let diagnostics: [String]
}

public enum MachOLinkEditParseError: Error, LocalizedError, Equatable {
    case invalid(String)
    public var errorDescription: String? { if case .invalid(let value) = self { return "Mach-O LinkEdit 证据解析失败：\(value)" }; return nil }
}

/// Slice-relative, bounds-checked decoder for LC_DYSYMTAB, nlist, export trie and classic bind streams.
/// It emits static file evidence only; it does not emulate dyld or claim runtime symbol resolution.
public struct MachOLinkEditEvidenceAnalyzer: Sendable {
    public let maximumSymbols: UInt32; public let maximumExports: Int; public let maximumBinds: Int; public let maximumDYSYMTABRecords: UInt64
    public init(maximumSymbols: UInt32 = 2_000_000, maximumExports: Int = 500_000, maximumBinds: Int = 1_000_000, maximumDYSYMTABRecords: UInt64 = 1_000_000) {
        self.maximumSymbols = maximumSymbols; self.maximumExports = maximumExports; self.maximumBinds = maximumBinds; self.maximumDYSYMTABRecords = maximumDYSYMTABRecords
    }
    private struct Segment { let name: String; let vm: UInt64; let vmSize: UInt64; let file: UInt64; let fileSize: UInt64 }
    private struct Commands { var symtab: (UInt32,UInt32,UInt32,UInt32)?; var dysym: [UInt32]?; var exports: (UInt32,UInt32)?; var bind: (UInt32,UInt32)?; var weak: (UInt32,UInt32)?; var lazy: (UInt32,UInt32)?; var chainedFixups: (UInt32,UInt32)?; var segments: [Segment] = [] }

    public func analyze(data: Data, slices: [MachOSliceDescriptor]) throws -> MachOLinkEditEvidenceReport {
        let values = try slices.enumerated().map { try analyzeSlice(data: data, slice: $0.element, index: $0.offset) }
        return .init(schemaVersion: 1, slices: values, diagnostics: ["DYSYMTAB/nlist/Export Trie/Classic Bind 均为静态文件结构证据。", "不将 bind opcode 记录等同于 dyld 已成功解析，也不将 export 记录等同于目标进程可访问。"])
    }
    private func analyzeSlice(data: Data, slice: MachOSliceDescriptor, index: Int) throws -> MachOSliceLinkEditEvidence {
        let base = slice.fileOffset, end = base + slice.fileSize
        let magic = try u32(data, base, little: true); let little = magic == 0xfeedfacf || magic == 0xfeedface
        let header: UInt64 = slice.is64Bit ? 32 : 28
        let ncmds = try u32(data, base + 16, little: little), cmdBytes = UInt64(try u32(data, base + 20, little: little))
        guard ncmds <= 65_536, header <= slice.fileSize, cmdBytes <= slice.fileSize - header else { throw MachOLinkEditParseError.invalid("load command region") }
        var commands = Commands(), cursor = base + header, commandEnd = cursor + cmdBytes
        for _ in 0..<ncmds {
            guard cursor <= commandEnd, commandEnd - cursor >= 8 else { throw MachOLinkEditParseError.invalid("truncated load command") }
            let cmd = try u32(data,cursor,little:little), size = UInt64(try u32(data,cursor+4,little:little))
            guard size >= 8, size <= commandEnd-cursor else { throw MachOLinkEditParseError.invalid("load command size") }
            switch cmd {
            case 0x2:
                guard size == 24, commands.symtab == nil else { throw MachOLinkEditParseError.invalid("LC_SYMTAB size or duplicate command") }
                commands.symtab = (try u32(data,cursor+8,little:little),try u32(data,cursor+12,little:little),try u32(data,cursor+16,little:little),try u32(data,cursor+20,little:little))
            case 0xb:
                guard size == 80, commands.dysym == nil else { throw MachOLinkEditParseError.invalid("LC_DYSYMTAB size or duplicate command") }
                commands.dysym = try (0..<18).map { try u32(data,cursor+8+UInt64($0*4),little:little) }
            case 0x22, 0x80000022:
                guard size == 48, commands.bind == nil, commands.weak == nil, commands.lazy == nil else { throw MachOLinkEditParseError.invalid("LC_DYLD_INFO size or duplicate command") }
                commands.bind = (try u32(data,cursor+16,little:little),try u32(data,cursor+20,little:little))
                commands.weak = (try u32(data,cursor+24,little:little),try u32(data,cursor+28,little:little))
                commands.lazy = (try u32(data,cursor+32,little:little),try u32(data,cursor+36,little:little))
                let dyldExport = (try u32(data,cursor+40,little:little),try u32(data,cursor+44,little:little))
                if dyldExport.1 > 0 {
                    guard commands.exports == nil else { throw MachOLinkEditParseError.invalid("export trie is specified by multiple load commands") }
                    commands.exports = dyldExport
                }
            case 0x80000034:
                guard size == 16, commands.chainedFixups == nil else { throw MachOLinkEditParseError.invalid("LC_DYLD_CHAINED_FIXUPS size or duplicate command") }
                commands.chainedFixups = (try u32(data,cursor+8,little:little),try u32(data,cursor+12,little:little))
            case 0x80000033:
                guard size == 16, commands.exports == nil else { throw MachOLinkEditParseError.invalid("LC_DYLD_EXPORTS_TRIE size or duplicate export source") }
                commands.exports = (try u32(data,cursor+8,little:little),try u32(data,cursor+12,little:little))
            case 0x19, 0x1:
                let is64 = cmd == 0x19, fixed: UInt64 = is64 ? 72 : 56
                guard size >= fixed else { throw MachOLinkEditParseError.invalid("LC_SEGMENT size") }
                let name = try fixedString(data,cursor+8,16), vm = is64 ? try u64(data,cursor+24,little:little) : UInt64(try u32(data,cursor+24,little:little))
                let vmsize = is64 ? try u64(data,cursor+32,little:little) : UInt64(try u32(data,cursor+28,little:little))
                let file = is64 ? try u64(data,cursor+40,little:little) : UInt64(try u32(data,cursor+32,little:little))
                let filesize = is64 ? try u64(data,cursor+48,little:little) : UInt64(try u32(data,cursor+36,little:little))
                let (fileEnd, overflow) = file.addingReportingOverflow(filesize)
                guard !overflow, fileEnd <= slice.fileSize else { throw MachOLinkEditParseError.invalid("segment file range") }
                commands.segments.append(.init(name:name,vm:vm,vmSize:vmsize,file:file,fileSize:filesize))
            default: break
            }
            cursor += size
        }
        guard cursor == commandEnd else { throw MachOLinkEditParseError.invalid("load command byte count mismatch") }
        var symbols: [MachONListEvidence] = []
        if let st = commands.symtab {
            let (symoff,nsyms,stroff,strsize) = st, entry: UInt64 = slice.is64Bit ? 16 : 12
            guard nsyms <= maximumSymbols else { throw MachOLinkEditParseError.invalid("nlist count limit") }
            try range(base:base,end:end,offset:symoff,size:UInt64(nsyms)*entry,label:"nlist")
            try range(base:base,end:end,offset:stroff,size:UInt64(strsize),label:"string table")
            symbols.reserveCapacity(Int(nsyms))
            for i in 0..<nsyms {
                let p = base + UInt64(symoff) + UInt64(i)*entry, strx = try u32(data,p,little:little)
                guard strx == 0 || strx < strsize else { throw MachOLinkEditParseError.invalid("nlist string index") }
                let name = strx == 0 ? "" : try cString(data,base+UInt64(stroff)+UInt64(strx),Int(strsize-strx))
                let type = try u8(data,p+4), sect = try u8(data,p+5), desc = try u16(data,p+6,little:little)
                let value = slice.is64Bit ? try u64(data,p+8,little:little) : UInt64(try u32(data,p+8,little:little))
                symbols.append(.init(index:i,name:name,type:type,section:sect,description:desc,value:value))
            }
        }
        var dysymEvidence: MachODYSYMTABEvidence?
        if let d = commands.dysym {
            let nsyms = commands.symtab?.1 ?? 0
            for (start,count) in [(d[0],d[1]),(d[2],d[3]),(d[4],d[5])] where UInt64(start)+UInt64(count) > UInt64(nsyms) { throw MachOLinkEditParseError.invalid("DYSYMTAB symbol partition exceeds nsyms") }
            let specs: [(String,UInt32,UInt32,UInt32)] = [("toc",d[6],d[7],8),("module",d[8],d[9],slice.is64Bit ? 56:52),("external-reference",d[10],d[11],4),("indirect-symbol",d[12],d[13],4),("external-relocation",d[14],d[15],8),("local-relocation",d[16],d[17],8)]
            let recordTotal = specs.reduce(UInt64(0)) { partial, item in partial &+ UInt64(item.2) }
            guard recordTotal <= maximumDYSYMTABRecords else { throw MachOLinkEditParseError.invalid("DYSYMTAB record count limit") }
            var tables: [MachODYSYMTABTableEvidence] = [], records: [MachODYSYMTABRecordEvidence] = []
            for (kind,off,count,entry) in specs {
                try range(base:base,end:end,offset:off,size:UInt64(count)*UInt64(entry),label:"DYSYMTAB \(kind)")
                tables.append(.init(kind:kind,fileOffset:off,count:count,entrySize:entry))
            }
            func name(_ index: UInt32) -> String? { guard Int(index) < symbols.count else { return nil }; return symbols[Int(index)].name }
            for i in 0..<d[7] { let p=base+UInt64(d[6])+UInt64(i)*8, si=try u32(data,p,little:little), mi=try u32(data,p+4,little:little); guard si<nsyms,mi<d[9] else { throw MachOLinkEditParseError.invalid("TOC index") }; records.append(.init(kind:"toc",index:i,fields:["symbolIndex":UInt64(si),"moduleIndex":UInt64(mi)],symbolName:name(si))) }
            let moduleSize: UInt64 = slice.is64Bit ? 56 : 52
            for i in 0..<d[9] { let p=base+UInt64(d[8])+UInt64(i)*moduleSize; let fields = try (0..<9).map { try u32(data,p+UInt64($0*4),little:little) }; guard UInt64(fields[1])+UInt64(fields[2])<=UInt64(nsyms),UInt64(fields[5])+UInt64(fields[6])<=UInt64(nsyms),UInt64(fields[7])+UInt64(fields[8])<=UInt64(d[15]) else { throw MachOLinkEditParseError.invalid("module symbol/reference/relocation span") }; records.append(.init(kind:"module",index:i,fields:["moduleNameStringIndex":UInt64(fields[0]),"externalDefinedStart":UInt64(fields[1]),"externalDefinedCount":UInt64(fields[2]),"externalReferenceStart":UInt64(fields[3]),"externalReferenceCount":UInt64(fields[4]),"localStart":UInt64(fields[5]),"localCount":UInt64(fields[6]),"externalRelocationStart":UInt64(fields[7]),"externalRelocationCount":UInt64(fields[8])],symbolName:nil)) }
            for i in 0..<d[11] { let raw=try u32(data,base+UInt64(d[10])+UInt64(i)*4,little:little), si=raw>>8; guard si<nsyms else { throw MachOLinkEditParseError.invalid("external reference symbol index") }; records.append(.init(kind:"external-reference",index:i,fields:["symbolIndex":UInt64(si),"flags":UInt64(raw&0xff)],symbolName:name(si))) }
            for i in 0..<d[13] { let raw=try u32(data,base+UInt64(d[12])+UInt64(i)*4,little:little), special=raw&0xc0000000, si=raw&0x3fffffff; if special == 0 && si >= nsyms { throw MachOLinkEditParseError.invalid("indirect symbol index") }; records.append(.init(kind:"indirect-symbol",index:i,fields:["raw":UInt64(raw),"symbolIndex":UInt64(si),"specialFlags":UInt64(special)],symbolName:special == 0 ? name(si):nil)) }
            for (kind,off,count) in [("external-relocation",d[14],d[15]),("local-relocation",d[16],d[17])] { for i in 0..<count { let p=base+UInt64(off)+UInt64(i)*8,a=try u32(data,p,little:little),b=try u32(data,p+4,little:little),scattered=(a&0x80000000) != 0,si=b&0x00ffffff,ext=(b>>27)&1; if !scattered && ext == 1 && si >= nsyms { throw MachOLinkEditParseError.invalid("relocation symbol index") }; records.append(.init(kind:kind,index:i,fields:["rawAddressWord":UInt64(a),"rawInfoWord":UInt64(b),"address":UInt64(scattered ? a&0x00ffffff:a),"symbolIndex":UInt64(si),"type":UInt64((b>>28)&0xf),"length":UInt64((b>>25)&3),"pcRelative":UInt64((b>>24)&1),"external":UInt64(ext),"scattered":scattered ? 1:0],symbolName:(!scattered && ext == 1) ? name(si):nil)) } }
            dysymEvidence = .init(localSymbols:d[0]..<(d[0]+d[1]),externalDefinedSymbols:d[2]..<(d[2]+d[3]),undefinedSymbols:d[4]..<(d[4]+d[5]),tables:tables,records:records)
        }
        var exports: [MachOExportEvidence] = []
        if let x=commands.exports, x.1>0 { try range(base:base,end:end,offset:x.0,size:UInt64(x.1),label:"export trie"); exports=try parseTrie(data:data,offset:base+UInt64(x.0),size:Int(x.1)) }
        var binds: [MachOBindEvidence] = []
        for (stream,rangeValue,lazy,weak) in [("regular",commands.bind,false,false),("weak",commands.weak,false,true),("lazy",commands.lazy,true,false)] {
            if let r=rangeValue,r.1>0 { try range(base:base,end:end,offset:r.0,size:UInt64(r.1),label:"\(stream) bind"); binds += try parseBind(data:data,offset:base+UInt64(r.0),size:Int(r.1),stream:stream,lazy:lazy,weak:weak,segments:commands.segments,base:base,pointerSize:slice.is64Bit ? 8:4) }
        }
        let chained = try commands.chainedFixups.map { try parseChainedFixups(data: data, base: base, end: end, range: $0, little: little) }
        return .init(sliceIndex:index,dysymtab:dysymEvidence,symbols:symbols,exports:exports,binds:binds,chainedFixups:chained,diagnostics:[])
    }

    private func parseChainedFixups(data: Data, base: UInt64, end: UInt64,
                                    range: (UInt32, UInt32), little: Bool) throws -> MachOChainedFixupsHeaderEvidence {
        let (offset, size) = range
        try self.range(base: base, end: end, offset: offset, size: UInt64(size), label: "chained fixups")
        guard size >= 28 else { throw MachOLinkEditParseError.invalid("chained fixups header truncated") }
        let payload = base + UInt64(offset)
        let version = try u32(data, payload, little: little)
        let starts = try u32(data, payload + 4, little: little)
        let importsOffset = try u32(data, payload + 8, little: little)
        let symbolsOffset = try u32(data, payload + 12, little: little)
        let count = try u32(data, payload + 16, little: little)
        let format = try u32(data, payload + 20, little: little)
        let symbolsFormat = try u32(data, payload + 24, little: little)
        guard version == 0, starts >= 28, starts < size, importsOffset >= 28, importsOffset <= size,
              symbolsOffset >= 28, symbolsOffset < size, count <= maximumSymbols else {
            throw MachOLinkEditParseError.invalid("chained fixups header fields")
        }
        let entrySize: UInt64
        switch format { case 1: entrySize = 4; case 2: entrySize = 8; case 3: entrySize = 16
        default: throw MachOLinkEditParseError.invalid("unsupported chained import format \(format)") }
        let importBytes = UInt64(count) * entrySize
        guard UInt64(importsOffset) <= UInt64(size), importBytes <= UInt64(size) - UInt64(importsOffset) else {
            throw MachOLinkEditParseError.invalid("chained imports table bounds")
        }
        var imports: [MachOChainedImportEvidence] = []
        var diagnostics: [String] = []
        if symbolsFormat != 0 { diagnostics.append("Compressed chained symbol pool is not decompressed in this pass.") }
        for index in 0..<count {
            let p = payload + UInt64(importsOffset) + UInt64(index) * entrySize
            let word = try u32(data, p, little: little)
            let ordinal: Int32, weak: Bool, nameOffset: UInt32, addend: Int64
            if format == 3 {
                let ordinalBits = try u16(data, p, little: little)
                let weakBits = try u16(data, p + 2, little: little)
                ordinal = Int32(Int16(bitPattern: ordinalBits))
                weak = (weakBits & 1) != 0
                nameOffset = try u32(data, p + 4, little: little)
                addend = Int64(bitPattern: try u64(data, p + 8, little: little))
            } else {
                ordinal = Int32(Int8(bitPattern: UInt8(word & 0xff)))
                weak = (word & 0x100) != 0
                nameOffset = word >> 9
                addend = format == 2 ? Int64(Int32(bitPattern: try u32(data, p + 4, little: little))) : 0
            }
            var name: String?
            if symbolsFormat == 0 {
                let nameStart = UInt64(symbolsOffset) + UInt64(nameOffset)
                if nameStart < UInt64(size) { name = try? cString(data, payload + nameStart, Int(UInt64(size) - nameStart)) }
            }
            imports.append(.init(index: index, libraryOrdinal: ordinal, weakImport: weak, symbolName: name, addend: addend))
        }
        return .init(version: version, startsOffset: starts, importsOffset: importsOffset,
                     symbolsOffset: symbolsOffset, importsCount: count, importsFormat: format,
                     symbolsFormat: symbolsFormat, imports: imports, diagnostics: diagnostics)
    }

    private func parseTrie(data:Data,offset:UInt64,size:Int)throws->[MachOExportEvidence] {
        var output:[MachOExportEvidence]=[], visited=Set<Int>(), stack:[(Int,String)]=[(0,"")]
        var visitedNodeCount = 0
        let maximumTrieNodes = min(1_000_000, max(1, size))
        while let (node,name)=stack.popLast() {
            guard node>=0,node<size,visited.insert(node).inserted else { throw MachOLinkEditParseError.invalid("export trie cycle or node offset") }
            visitedNodeCount += 1
            guard visitedNodeCount <= maximumTrieNodes else { throw MachOLinkEditParseError.invalid("export trie node count limit") }
            guard output.count<maximumExports else { throw MachOLinkEditParseError.invalid("export count limit") }
            var p=node; let terminalValue=try readULEB(data,offset+UInt64(p),offset+UInt64(size)); p += ulebLength(data,offset+UInt64(p),offset+UInt64(size))
            guard terminalValue <= UInt64(size - p) else { throw MachOLinkEditParseError.invalid("export terminal bounds") }
            let terminal = Int(terminalValue)
            if terminal>0 { let t=offset+UInt64(p), limit=t+UInt64(terminal); var q=t; let flags=try readULEB(data,q,limit); q += UInt64(ulebLength(data,q,limit))
                var address:UInt64?, ordinal:UInt64?, imported:String?, resolver:UInt64?
                if flags&0x08 != 0 { ordinal=try readULEB(data,q,limit); q += UInt64(ulebLength(data,q,limit)); imported=try cString(data,q,Int(limit-q)) }
                else { address=try readULEB(data,q,limit); q += UInt64(ulebLength(data,q,limit)); if flags&0x10 != 0 { resolver=try readULEB(data,q,limit); q += UInt64(ulebLength(data,q,limit)) } }
                guard q<=limit else { throw MachOLinkEditParseError.invalid("export terminal payload") }
                output.append(.init(name:name,flags:flags,address:address,reexportOrdinal:ordinal,importedName:imported,resolver:resolver))
            }
            p += terminal; guard p<size else { throw MachOLinkEditParseError.invalid("export child count") }; let count=Int(try u8(data,offset+UInt64(p))); p += 1
            for _ in 0..<count { let edge=try cString(data,offset+UInt64(p),size-p); p += edge.utf8.count+1; let child=try readULEB(data,offset+UInt64(p),offset+UInt64(size)); p += ulebLength(data,offset+UInt64(p),offset+UInt64(size)); guard child>0,child<UInt64(size) else { throw MachOLinkEditParseError.invalid("export child node") }; stack.append((Int(child),name+edge)) }
        }
        return output
    }
    private func parseBind(data:Data,offset:UInt64,size:Int,stream:String,lazy:Bool,weak:Bool,segments:[Segment],base:UInt64,pointerSize:UInt64)throws->[MachOBindEvidence] {
        struct Target { let ordinal:Int64; let symbol:String; let type:UInt8; let addend:Int64; let weak:Bool }
        var p=0,ordinal:Int64=0,symbol="",type:UInt8=1,addend:Int64=0,symbolWeak=false,segment:UInt32?,segmentOffset:UInt64?,out:[MachOBindEvidence]=[]
        var threadedOrdinalTable:[Target]=[],threadedOrdinalTableExpected:Int?,buildingThreadedOrdinalTable=false
        var threadedVisited=Set<UInt64>()
        func uleb() throws -> UInt64 { let v=try readULEB(data,offset+UInt64(p),offset+UInt64(size)); p += ulebLength(data,offset+UInt64(p),offset+UInt64(size)); return v }
        func sleb() throws -> Int64 { let v=try readSLEB(data,offset+UInt64(p),offset+UInt64(size)); p += slebLength(data,offset+UInt64(p),offset+UInt64(size)); return v }
        func advance(_ amount:UInt64) {
            // dyld bind streams use unsigned ULEB operands whose two's-complement
            // encodings can intentionally wrap the running segment offset.
            // The final slot is still range-checked by emit()/APPLY before access.
            segmentOffset = (segmentOffset ?? 0) &+ amount
        }
        func emit(_ opOffset:Int)throws {
            guard let si=segment,Int(si)<segments.count,let so=segmentOffset else { throw MachOLinkEditParseError.invalid("bind location has no valid segment") }
            let s=segments[Int(si)],width:UInt64 = type == 1 ? pointerSize:4
            guard so<=s.vmSize,width<=s.vmSize-so else { throw MachOLinkEditParseError.invalid("bind VM location outside segment") }
            let (vm, vmOverflow) = s.vm.addingReportingOverflow(so)
            guard !vmOverflow else { throw MachOLinkEditParseError.invalid("bind VM address overflow") }
            let fo:UInt64?
            if so<=s.fileSize && width<=s.fileSize-so {
                let (fileAddress, fileOverflow) = s.file.addingReportingOverflow(so)
                guard !fileOverflow else { throw MachOLinkEditParseError.invalid("bind file offset overflow") }
                fo = fileAddress
            } else { fo = nil }
            out.append(.init(stream:stream,opcodeOffset:UInt32(opOffset),symbol:symbol,libraryOrdinal:ordinal,bindType:type,addend:addend,segmentIndex:si,segmentOffset:so,vmAddress:vm,fileOffset:fo,weakImport:weak || symbolWeak))
        }
        func applyThreadedChain(_ opOffset:Int)throws {
            guard let si=segment,Int(si)<segments.count,let initial=segmentOffset else { throw MachOLinkEditParseError.invalid("threaded bind APPLY has no valid segment location") }
            guard !threadedOrdinalTable.isEmpty, threadedOrdinalTableExpected == threadedOrdinalTable.count else {
                throw MachOLinkEditParseError.invalid("threaded bind ordinal table is incomplete")
            }
            let s=segments[Int(si)]
            var slot=initial,chainCount=0
            while true {
                guard slot<=s.vmSize,8<=s.vmSize-slot,slot<=s.fileSize,8<=s.fileSize-slot else {
                    throw MachOLinkEditParseError.invalid("threaded bind pointer slot outside segment VM/file range")
                }
                let (relativeFile,fileOverflow)=s.file.addingReportingOverflow(slot)
                let (absoluteFile,baseOverflow)=base.addingReportingOverflow(relativeFile)
                let (slotVM,vmOverflow)=s.vm.addingReportingOverflow(slot)
                guard !fileOverflow,!baseOverflow,!vmOverflow,absoluteFile<=UInt64(data.count),8<=UInt64(data.count)-absoluteFile,
                      threadedVisited.insert(absoluteFile).inserted else {
                    throw MachOLinkEditParseError.invalid("threaded bind pointer overflow, duplicate slot, or cycle")
                }
                let raw=try u64(data,absoluteFile,little:true)
                let isBind=(raw & (UInt64(1)<<62)) != 0
                let isAuthenticated=(raw & (UInt64(1)<<63)) != 0
                let next=UInt64((raw>>51)&0x7ff)
                if isBind {
                    let tableIndex=Int(raw & 0xffff)
                    guard tableIndex<threadedOrdinalTable.count else { throw MachOLinkEditParseError.invalid("threaded bind ordinal outside ordinal table") }
                    let target=threadedOrdinalTable[tableIndex]
                    guard target.type == 1 else { throw MachOLinkEditParseError.invalid("threaded bind ordinal table contains non-pointer bind type") }
                    let pointerAddend:Int64
                    if isAuthenticated { pointerAddend=0 }
                    else {
                        let encoded=(raw>>32)&0x7ffff
                        let signExtended=Int64(bitPattern:(encoded << 45)) >> 45
                        pointerAddend=signExtended
                    }
                    let (combined,addendOverflow)=target.addend.addingReportingOverflow(pointerAddend)
                    guard !addendOverflow else { throw MachOLinkEditParseError.invalid("threaded bind combined addend overflow") }
                    out.append(.init(stream:stream,opcodeOffset:UInt32(opOffset),symbol:target.symbol,libraryOrdinal:target.ordinal,
                        bindType:target.type,addend:combined,segmentIndex:si,segmentOffset:slot,vmAddress:slotVM,fileOffset:relativeFile,
                        weakImport:weak || target.weak))
                }
                chainCount += 1
                guard chainCount<=maximumBinds,out.count<=maximumBinds else { throw MachOLinkEditParseError.invalid("threaded bind chain count limit") }
                if next==0 { break }
                let (delta,deltaOverflow)=next.multipliedReportingOverflow(by:8)
                let (following,slotOverflow)=slot.addingReportingOverflow(delta)
                guard !deltaOverflow,!slotOverflow,following>slot,following<s.vmSize else { throw MachOLinkEditParseError.invalid("threaded bind next pointer leaves segment") }
                slot=following
            }
        }
        while p<size { let opOffset=p,byte=try u8(data,offset+UInt64(p)); p += 1; let code=byte&0xf0,imm=byte&0x0f
            switch code {
            case 0x00:
                if lazy { ordinal=0;symbol="";type=1;addend=0;symbolWeak=false;segment=nil;segmentOffset=nil;continue }
                else { p=size;continue }
            case 0x10: ordinal=Int64(imm)
            case 0x20: let v=try uleb(); guard v<=UInt64(Int64.max) else { throw MachOLinkEditParseError.invalid("bind ordinal overflow") };ordinal=Int64(v)
            case 0x30: ordinal=Int64(Int8(bitPattern:0xf0|imm))
            case 0x40: symbolWeak=(imm&1) != 0;symbol=try cString(data,offset+UInt64(p),size-p);p += symbol.utf8.count+1
            case 0x50: guard (1...3).contains(imm) else { throw MachOLinkEditParseError.invalid("bind type") };type=imm
            case 0x60: addend=try sleb()
            case 0x70: segment=UInt32(imm);segmentOffset=try uleb()
            case 0x80: advance(try uleb())
            case 0x90:
                if buildingThreadedOrdinalTable {
                    guard threadedOrdinalTable.count < (threadedOrdinalTableExpected ?? 0) else { throw MachOLinkEditParseError.invalid("threaded bind ordinal table exceeds declared size") }
                    threadedOrdinalTable.append(.init(ordinal:ordinal,symbol:symbol,type:type,addend:addend,weak:symbolWeak))
                    if threadedOrdinalTable.count == threadedOrdinalTableExpected { buildingThreadedOrdinalTable=false }
                } else { try emit(opOffset);advance(pointerSize) }
            case 0xa0: try emit(opOffset);advance(pointerSize &+ (try uleb()))
            case 0xb0: try emit(opOffset);advance(UInt64(imm)&*pointerSize &+ pointerSize)
            case 0xc0:
                let count=try uleb(),skip=try uleb();guard count<=UInt64(maximumBinds-out.count) else { throw MachOLinkEditParseError.invalid("bind repeat limit") }
                for _ in 0..<count { try emit(opOffset);advance(pointerSize &+ skip) }
            case 0xd0:
                switch imm {
                case 0:
                    let count=try uleb()
                    guard count>0,count<=UInt64(maximumBinds),count<=UInt64(Int.max) else { throw MachOLinkEditParseError.invalid("threaded bind ordinal table size limit/zero") }
                    threadedOrdinalTableExpected=Int(count);threadedOrdinalTable.removeAll(keepingCapacity:true);buildingThreadedOrdinalTable=true
                case 1:
                    guard !buildingThreadedOrdinalTable,threadedOrdinalTableExpected != nil else { throw MachOLinkEditParseError.invalid("threaded bind APPLY before ordinal table completion") }
                    try applyThreadedChain(opOffset)
                    buildingThreadedOrdinalTable=false
                default: throw MachOLinkEditParseError.invalid("unknown threaded bind subopcode")
                }
            default: throw MachOLinkEditParseError.invalid("unknown bind opcode")
            }
            guard out.count<=maximumBinds else { throw MachOLinkEditParseError.invalid("bind count limit") }
        }
        if buildingThreadedOrdinalTable || (threadedOrdinalTableExpected != nil && threadedOrdinalTable.count != threadedOrdinalTableExpected) {
            throw MachOLinkEditParseError.invalid("unterminated/incomplete threaded bind ordinal table")
        }
        return out
    }
    private func range(base:UInt64,end:UInt64,offset:UInt32,size:UInt64,label:String)throws { let start=base+UInt64(offset);guard start>=base,start<=end,size<=end-start else { throw MachOLinkEditParseError.invalid("\(label) range outside slice") } }
    private func bytes(_ data:Data,_ offset:UInt64,_ count:UInt64)throws->[UInt8] { guard offset<=UInt64(data.count),count<=UInt64(data.count)-offset else { throw MachOLinkEditParseError.invalid("truncated bytes") };return Array(data[Int(offset)..<Int(offset+count)]) }
    private func u8(_ d:Data,_ o:UInt64)throws->UInt8 { try bytes(d,o,1)[0] }
    private func u16(_ d:Data,_ o:UInt64,little:Bool)throws->UInt16 { let b=try bytes(d,o,2);return little ? UInt16(b[0])|UInt16(b[1])<<8:UInt16(b[1])|UInt16(b[0])<<8 }
    private func u32(_ d:Data,_ o:UInt64,little:Bool)throws->UInt32 { let b=try bytes(d,o,4);return little ? UInt32(b[0])|UInt32(b[1])<<8|UInt32(b[2])<<16|UInt32(b[3])<<24:UInt32(b[3])|UInt32(b[2])<<8|UInt32(b[1])<<16|UInt32(b[0])<<24 }
    private func u64(_ d:Data,_ o:UInt64,little:Bool)throws->UInt64 { let b=try bytes(d,o,8);var v:UInt64=0;for i in 0..<8 {v |= UInt64(b[little ? i:7-i]) << (i*8)};return v }
    private func fixedString(_ d:Data,_ o:UInt64,_ n:Int)throws->String { String(decoding:try bytes(d,o,UInt64(n)).prefix{ $0 != 0 },as:UTF8.self) }
    private func cString(_ d:Data,_ o:UInt64,_ limit:Int)throws->String { guard limit>=0,o<=UInt64(d.count),UInt64(limit)<=UInt64(d.count)-o else { throw MachOLinkEditParseError.invalid("C string range") };let b=try bytes(d,o,UInt64(limit));guard let end=b.firstIndex(of:0) else { throw MachOLinkEditParseError.invalid("unterminated C string") };return String(decoding:b[..<end],as:UTF8.self) }
    private func readULEB(_ d:Data,_ start:UInt64,_ limit:UInt64)throws->UInt64 { var p=start,result:UInt64=0,shift=0;while p<limit {let b=try u8(d,p);p+=1;let payload=UInt64(b&0x7f);guard shift<64,(payload << shift) >> shift == payload else {throw MachOLinkEditParseError.invalid("ULEB overflow")};result |= payload << shift;if b&0x80==0{return result};shift+=7};throw MachOLinkEditParseError.invalid("truncated ULEB") }
    private func readSLEB(_ d:Data,_ start:UInt64,_ limit:UInt64)throws->Int64 { var p=start,result:UInt64=0,shift=0,b:UInt8=0;repeat{guard p<limit,shift<64 else{throw MachOLinkEditParseError.invalid("truncated/overflow SLEB")};b=try u8(d,p);p+=1;let payload=UInt64(b&0x7f);if shift==63 { guard payload==0 || payload==0x7f else { throw MachOLinkEditParseError.invalid("SLEB overflow") };result |= (payload&1) << 63 } else { result |= payload << shift };shift+=7}while b&0x80 != 0;if shift<64 && b&0x40 != 0 {result |= (~UInt64(0)) << shift};return Int64(bitPattern:result) }
    private func ulebLength(_ d:Data,_ start:UInt64,_ limit:UInt64)->Int { var p=start;while p<limit {let b=(try? u8(d,p)) ?? 0;p+=1;if b&0x80==0{break}};return Int(p-start) }
    private func slebLength(_ d:Data,_ start:UInt64,_ limit:UInt64)->Int { ulebLength(d,start,limit) }
}
