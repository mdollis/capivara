import Foundation
import CryptoKit

enum DuplicateScanner {
    static func scan(folders: [String], minSize: Int64, _ r: Reporter) -> [Finding] {
        let libraryPrefix = FS.home + "/Library"
        var bySize: [Int64: Set<String>] = [:]
        var count = 0
        var seenInodes = Set<String>()
        let keys: [URLResourceKey] = [.isRegularFileKey, .fileSizeKey, .isSymbolicLinkKey]

        for folder in folders {
            r.report("Indexando \(FS.tilde(folder))…", force: true)
            guard let en = FS.fm.enumerator(at: URL(fileURLWithPath: folder), includingPropertiesForKeys: keys,
                                            options: [.skipsHiddenFiles, .skipsPackageDescendants],
                                            errorHandler: { _, _ in true }) else { continue }
            for case let u as URL in en {
                autoreleasepool {
                    if u.path.hasPrefix(libraryPrefix) { en.skipDescendants(); return }
                    guard let v = try? u.resourceValues(forKeys: Set(keys)), v.isRegularFile == true,
                          v.isSymbolicLink != true, let s = v.fileSize, Int64(s) >= minSize else { return }
                    var st = stat()
                    guard lstat(u.path, &st) == 0 else { return }
                    // Arquivo só na nuvem (iCloud): ler forçaria o download. Pula.
                    if st.st_flags & 0x4000_0000 != 0 { return } // SF_DATALESS
                    // Links físicos apontam para o mesmo conteúdo no disco: não são cópias.
                    guard seenInodes.insert("\(st.st_dev):\(st.st_ino)").inserted else { return }
                    bySize[Int64(s), default: []].insert(u.resolvingSymlinksInPath().path)
                    count += 1
                    if count % 300 == 0 { r.report("Indexados \(count) arquivos…") }
                }
            }
        }

        let candidates = bySize.filter { $0.value.count > 1 }
        var groups: [(size: Int64, paths: [String])] = []
        var done = 0
        for (size, paths) in candidates {
            done += 1
            r.report("Comparando conteúdo (\(done)/\(candidates.count))…")
            // Stage 1: hash of the first 64 KB
            var partial: [String: [String]] = [:]
            for p in paths { if let hsh = hash(p, limit: 65_536) { partial[hsh, default: []].append(p) } }
            // Stage 2: full hash only where the head matches
            for (_, ps) in partial where ps.count > 1 {
                var full: [String: [String]] = [:]
                for p in ps {
                    if size <= 65_536 { full["same", default: []].append(p) }
                    else if let hsh = hash(p, limit: nil) { full[hsh, default: []].append(p) }
                }
                for (_, same) in full where same.count > 1 { groups.append((size, same)) }
            }
        }

        groups.sort { $0.size * Int64($0.paths.count - 1) > $1.size * Int64($1.paths.count - 1) }
        var out: [Finding] = []
        for (i, g) in groups.prefix(3000).enumerated() {
            let sorted = g.paths.sorted {
                let a = FS.created($0) ?? .distantFuture, b = FS.created($1) ?? .distantFuture
                return a == b ? $0.count < $1.count : a < b
            }
            let name = (sorted[0] as NSString).lastPathComponent
            let group = "#\(i + 1) \(name) — \(sorted.count) cópias de \(FS.fmt(g.size))"
            for (j, p) in sorted.enumerated() {
                let folder = FS.tilde((p as NSString).deletingLastPathComponent)
                out.append(Finding(group: group, title: (p as NSString).lastPathComponent,
                                   detail: (j == 0 ? "Mais antigo — sugerido manter • " : "Cópia • ") + "em \(folder) • criado \(FS.date(FS.created(p)))",
                                   path: p, size: g.size, severity: j == 0 ? .ok : .info, action: .trash,
                                   preselected: j > 0))
            }
        }
        return out
    }

    static func hash(_ path: String, limit: Int?) -> String? {
        guard let fh = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? fh.close() }
        var hasher = SHA256()
        var remaining = limit ?? Int.max
        while remaining > 0 {
            let ok: Bool = autoreleasepool {
                guard let chunk = try? fh.read(upToCount: min(1 << 20, remaining)), !chunk.isEmpty else { return false }
                hasher.update(data: chunk)
                remaining -= chunk.count
                return true
            }
            if !ok { break }
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
