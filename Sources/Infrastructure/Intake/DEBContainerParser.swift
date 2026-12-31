import Foundation


public protocol DEBDeepInspecting: Sendable {
    /// Must validate decompression streams, tar checksums/entries, control fields and payload.
    /// Returning `.complete` is a strong assertion; implementations must not infer it from ar headers.
    func deeplyInspect(_ url: URL) async throws -> DEBInspectionEvidence
}

/// Bounded streaming ar preflight. It deliberately does NOT claim a package is complete:
/// compressed control/data members and tar payloads need the deep archive adapter above.
public struct DEBContainerParser: Sendable {
    public struct Limits: Sendable { public let maxBytes: UInt64; public let maxMembers: Int
        public init(maxBytes: UInt64 = 2 * 1024 * 1024 * 1024, maxMembers: Int = 4096) { self.maxBytes = maxBytes; self.maxMembers = maxMembers } }
    private let limits: Limits
    public init(limits: Limits = .init()) { self.limits = limits }

    public func preflight(_ url: URL) throws -> DEBInspectionEvidence {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard (attrs[.type] as? FileAttributeType) == .typeRegular,
              let size = (attrs[.size] as? NSNumber)?.uint64Value, size >= 8, size <= limits.maxBytes else {
            return .init(integrity: .invalid, diagnostics: ["DEB 必须是大小在限制内的普通文件"])
        }
        let handle = try FileHandle(forReadingFrom: url); defer { try? handle.close() }
        guard try handle.read(upToCount: 8) == Data("!<arch>\n".utf8) else {
            return .init(integrity: .invalid, diagnostics: ["缺少 ar magic；拒绝按 .deb 扩展名猜测"])
        }
        var names = Set<String>(), orderedNames: [String] = [], count = 0
        var markerBytes = Data(), hasMarker = false, hasControl = false, hasData = false
        var diagnostics: [String] = []
        while true {
            let header = try handle.read(upToCount: 60) ?? Data()
            if header.isEmpty { break }
            count += 1
            guard count <= limits.maxMembers, header.count == 60,
                  header[58] == 0x60, header[59] == 0x0A,
                  let raw = String(data: header[0..<16], encoding: .ascii)?.trimmingCharacters(in: .whitespaces),
                  let timestamp = String(data: header[16..<28], encoding: .ascii)?.trimmingCharacters(in: .whitespaces),
                  let uid = String(data: header[28..<34], encoding: .ascii)?.trimmingCharacters(in: .whitespaces),
                  let gid = String(data: header[34..<40], encoding: .ascii)?.trimmingCharacters(in: .whitespaces),
                  let mode = String(data: header[40..<48], encoding: .ascii)?.trimmingCharacters(in: .whitespaces),
                  let sizeText = String(data: header[48..<58], encoding: .ascii)?.trimmingCharacters(in: .whitespaces),
                  timestamp.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                  uid.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                  gid.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                  mode.utf8.allSatisfy({ $0 >= 48 && $0 <= 55 }),
                  sizeText.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                  let memberSize = UInt64(sizeText), memberSize <= size else {
                return .init(integrity: .invalid, diagnostics: ["ar member header/metadata 截断或字段非法"])
            }
            var name = raw; if name.hasSuffix("/") { name.removeLast() }
            guard !name.isEmpty, !name.hasPrefix("/"), !name.hasPrefix("#1/"),
                  name.utf8.allSatisfy({ $0 >= 0x21 && $0 <= 0x7e }),
                  !name.contains("/"), !name.contains("\\"), !name.contains(where: { $0.isWhitespace }), names.insert(name).inserted else {
                return .init(integrity: .invalid, diagnostics: ["ar member 名称非法或重复"])
            }
            orderedNames.append(name)
            if name == "debian-binary" { hasMarker = true }
            if name == "control.tar" || name.hasPrefix("control.tar.") { hasControl = true }
            if name == "data.tar" || name.hasPrefix("data.tar.") { hasData = true }
            // Seek over member body; read only small signature prefix to avoid loading DEB into memory.
            if memberSize > 0 {
                let prefix = try handle.read(upToCount: Int(min(memberSize, name == "debian-binary" ? 4 : 8))) ?? Data()
                guard UInt64(prefix.count) == min(memberSize, name == "debian-binary" ? 4 : 8) else { return .init(integrity: .invalid, diagnostics: ["ar member 内容截断"]) }
                if name == "debian-binary" { markerBytes = prefix }
                let remaining = memberSize - UInt64(prefix.count)
                if remaining > 0 {
                    let current = try handle.offset()
                    guard current <= size, remaining <= size - current else { return .init(integrity: .invalid, diagnostics: ["ar member 声明长度越过文件末尾"]) }
                    try handle.seek(toOffset: current + remaining)
                }
            }
            if memberSize % 2 == 1 {
                guard try handle.read(upToCount: 1) == Data([0x0A]) else { return .init(integrity: .invalid, diagnostics: ["ar odd-byte padding 无效"]) }
            }
        }
        if orderedNames.first != "debian-binary" || markerBytes != Data("2.0\n".utf8) {
            // A marker-less, single data.tar archive is an incomplete import candidate,
            // not an installable DEB. Deep DEB integrity validation must still validate the payload before Payload extraction stage.
            let onlyDataMember = orderedNames.count == 1 && orderedNames[0].hasPrefix("data.tar")
            let markerAbsent = !orderedNames.contains("debian-binary")
            if onlyDataMember && markerAbsent {
                return .init(integrity: .requiresDeepValidation, hasPayloadArchive: true,
                             diagnostics: ["缺少 debian-binary：仅作为不完整 Payload 候选交给 DEB 深度验证，禁止完整包安装"])
            }
            return .init(integrity: .invalid, diagnostics: ["debian-binary 必须是首成员且格式版本严格为 2.0"])
        }
        let controlIndexes = orderedNames.indices.filter { orderedNames[$0] == "control.tar" || orderedNames[$0].hasPrefix("control.tar.") }
        let dataIndexes = orderedNames.indices.filter { orderedNames[$0] == "data.tar" || orderedNames[$0].hasPrefix("data.tar.") }
        guard controlIndexes.count <= 1, dataIndexes.count <= 1,
              controlIndexes.first == nil || dataIndexes.first == nil || controlIndexes[0] < dataIndexes[0] else {
            return .init(integrity: .invalid, diagnostics: ["DEB 核心成员重复或顺序错误"])
        }
        let dataIndex = dataIndexes.first ?? orderedNames.count
        for index in 1..<dataIndex {
            let name = orderedNames[index]
            if index != controlIndexes.first && !name.hasPrefix("_") {
                return .init(integrity: .invalid, diagnostics: ["核心成员之间出现非下划线扩展成员：\(name)"])
            }
        }
        guard hasMarker, hasControl, hasData else {
            return .init(integrity: .requiresDeepValidation, hasControlArchive: hasControl, hasPayloadArchive: hasData,
                         diagnostics: ["DEB 核心成员不完整；DEB 验证不修复，完整性仍需深度验证"])
        }
        diagnostics.append("外层 ar 结构及核心成员顺序通过；尚未验证压缩流、tar checksum、control 字段及 Payload，不能判定完整 DEB")
        return .init(integrity: .requiresDeepValidation, hasControlArchive: true, hasPayloadArchive: true, diagnostics: diagnostics)
    }
}
