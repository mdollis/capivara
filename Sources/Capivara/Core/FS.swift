import Foundation

enum FS {
    static let fm = FileManager.default
    static let home: String = NSHomeDirectory()

    static func exists(_ p: String) -> Bool { fm.fileExists(atPath: p) }

    static func isDirectory(_ p: String) -> Bool {
        var d: ObjCBool = false
        return fm.fileExists(atPath: p, isDirectory: &d) && d.boolValue
    }

    static func list(_ p: String) -> [String] {
        ((try? fm.contentsOfDirectory(atPath: p)) ?? []).sorted()
    }

    /// nil when the directory can't be read (e.g. missing Full Disk Access).
    static func tryList(_ p: String) -> [String]? {
        try? fm.contentsOfDirectory(atPath: p)
    }

    static func modified(_ p: String) -> Date? {
        (try? fm.attributesOfItem(atPath: p))?[.modificationDate] as? Date
    }

    static func created(_ p: String) -> Date? {
        (try? fm.attributesOfItem(atPath: p))?[.creationDate] as? Date
    }

    /// Allocated size on disk (recursive for directories, symlinks not followed).
    static func size(_ p: String) -> Int64 {
        let url = URL(fileURLWithPath: p)
        let keys: Set<URLResourceKey> = [.totalFileAllocatedSizeKey, .fileAllocatedSizeKey, .isDirectoryKey, .isSymbolicLinkKey]
        guard let rv = try? url.resourceValues(forKeys: keys) else { return 0 }
        if rv.isSymbolicLink == true { return 0 }
        if rv.isDirectory != true { return Int64(rv.totalFileAllocatedSize ?? rv.fileAllocatedSize ?? 0) }
        var total: Int64 = 0
        let fileKeys: [URLResourceKey] = [.totalFileAllocatedSizeKey, .fileAllocatedSizeKey, .isRegularFileKey]
        guard let en = fm.enumerator(at: url, includingPropertiesForKeys: fileKeys, options: [],
                                     errorHandler: { _, _ in true }) else { return 0 }
        for case let u as URL in en {
            autoreleasepool {
                if let v = try? u.resourceValues(forKeys: Set(fileKeys)), v.isRegularFile == true {
                    total += Int64(v.totalFileAllocatedSize ?? v.fileAllocatedSize ?? 0)
                }
            }
        }
        return total
    }

    static func fmt(_ b: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: b, countStyle: .file)
    }

    static func tilde(_ p: String) -> String {
        p.hasPrefix(home) ? "~" + p.dropFirst(home.count) : p
    }

    static func plist(_ p: String) -> [String: Any]? {
        NSDictionary(contentsOfFile: p) as? [String: Any]
    }

    static func canRead(_ p: String) -> Bool {
        guard let h = FileHandle(forReadingAtPath: p) else { return false }
        try? h.close()
        return true
    }

    static func isMachO(_ p: String) -> Bool {
        guard !isDirectory(p), let h = FileHandle(forReadingAtPath: p) else { return false }
        defer { try? h.close() }
        guard let d = try? h.read(upToCount: 4), d.count == 4 else { return false }
        let magic = d.withUnsafeBytes { $0.load(as: UInt32.self) }
        return [0xfeedfacf, 0xcffaedfe, 0xfeedface, 0xcefaedfe, 0xcafebabe, 0xbebafeca].contains(magic)
    }

    static func daysAgo(_ d: Date) -> Int {
        max(0, Int(Date().timeIntervalSince(d) / 86_400))
    }

    static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "pt_BR")
        f.dateStyle = .short
        f.timeStyle = .none
        return f
    }()

    static func date(_ d: Date?) -> String {
        guard let d else { return "?" }
        return dateFormatter.string(from: d)
    }

    static func normalize(_ s: String) -> String {
        String(s.lowercased().unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) })
    }
}
