import Foundation

/// Implements Debian version ordering (epoch, upstream version, Debian revision),
/// including dpkg's special ordering for '~'.
public struct DebianVersionComparator: Sendable {
    public init() {}

    public func compare(_ lhs: String, _ rhs: String) -> ComparisonResult {
        let left = split(lhs), right = split(rhs)
        if left.epoch != right.epoch { return left.epoch < right.epoch ? .orderedAscending : .orderedDescending }
        let upstream = comparePart(left.upstream, right.upstream)
        if upstream != .orderedSame { return upstream }
        return comparePart(left.revision, right.revision)
    }

    private func split(_ value: String) -> (epoch: UInt64, upstream: String, revision: String) {
        var body = value
        var epoch: UInt64 = 0
        if let colon = body.firstIndex(of: ":"), let parsed = UInt64(body[..<colon]) {
            epoch = parsed; body = String(body[body.index(after: colon)...])
        }
        let revision: String
        if let dash = body.lastIndex(of: "-") { revision = String(body[body.index(after: dash)...]); body = String(body[..<dash]) }
        else { revision = "0" }
        return (epoch, body, revision)
    }

    private func comparePart(_ lhs: String, _ rhs: String) -> ComparisonResult {
        let a = Array(lhs.utf8), b = Array(rhs.utf8)
        var i = 0, j = 0
        while i < a.count || j < b.count {
            while (i < a.count && !isDigit(a[i])) || (j < b.count && !isDigit(b[j])) {
                let ac = order(i < a.count ? a[i] : nil), bc = order(j < b.count ? b[j] : nil)
                if ac != bc { return ac < bc ? .orderedAscending : .orderedDescending }
                if i < a.count && !isDigit(a[i]) { i += 1 }
                if j < b.count && !isDigit(b[j]) { j += 1 }
            }
            while i < a.count && a[i] == 48 { i += 1 }
            while j < b.count && b[j] == 48 { j += 1 }
            let startI = i, startJ = j
            while i < a.count && isDigit(a[i]) { i += 1 }
            while j < b.count && isDigit(b[j]) { j += 1 }
            let lengthA = i - startI, lengthB = j - startJ
            if lengthA != lengthB { return lengthA < lengthB ? .orderedAscending : .orderedDescending }
            if lengthA > 0 {
                for offset in 0..<lengthA where a[startI + offset] != b[startJ + offset] {
                    return a[startI + offset] < b[startJ + offset] ? .orderedAscending : .orderedDescending
                }
            }
        }
        return .orderedSame
    }

    private func isDigit(_ byte: UInt8) -> Bool { byte >= 48 && byte <= 57 }
    private func order(_ byte: UInt8?) -> Int {
        guard let byte else { return 0 }
        if byte == 126 { return -1 }
        if isDigit(byte) { return 0 }
        if (byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122) { return Int(byte) }
        return Int(byte) + 256
    }
}
