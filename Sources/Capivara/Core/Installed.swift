import Foundation
import AppKit

struct AppInfo {
    var path: String
    var bundleID: String?
    var name: String
    var version: String?
}

/// Index of everything installed, used to decide whether a support file is orphaned.
final class InstalledIndex {
    private(set) var ids = Set<String>()          // lowercased bundle ids / launchd labels
    private(set) var idComponents = Set<String>() // normalized components of ids
    private(set) var names = Set<String>()        // normalized app / tool names

    static let genericWords: Set<String> = [
        "helper", "client", "agent", "desktop", "update", "updater", "launcher", "macos", "osx", "app",
        "application", "service", "services", "daemon", "plugin", "extension", "framework", "installer",
        "uninstaller", "free", "pro", "lite", "mac", "main", "core", "shared", "group", "login", "loginitem",
        "beta", "test", "debug", "release", "default", "user", "data", "cache", "settings",
    ]

    init(reporter: Reporter?) {
        reporter?.report("Indexando apps instalados…", force: true)
        var apps = Set(Installed.appBundles(in: ["/Applications", FS.home + "/Applications",
                                                 "/System/Applications", "/System/Library/CoreServices",
                                                 "/Library/Application Support"], depth: 3))
        let md = Shell.out("/usr/bin/mdfind", ["kMDItemContentType == 'com.apple.application-bundle'"], timeout: 20)
        for line in md.split(separator: "\n") { apps.insert(String(line)) }

        for app in apps {
            addBundle(app)
            for sub in ["Contents/Library/LoginItems", "Contents/Helpers", "Contents/Frameworks", "Contents/PlugIns",
                        "Contents/XPCServices", "Contents/Library/SystemExtensions", "Contents/Library/LaunchServices",
                        "Contents/Library/LaunchAgents", "Contents/Library/LaunchDaemons"] {
                let dir = app + "/" + sub
                for item in FS.list(dir) {
                    let p = dir + "/" + item
                    if [".app", ".appex", ".xpc", ".systemextension", ".framework"].contains(where: item.hasSuffix) {
                        addBundle(p)
                    } else if sub.hasSuffix("LaunchServices") {
                        addID(item)
                    } else if item.hasSuffix(".plist") {
                        addID(String(item.dropLast(6)))
                    }
                }
            }
        }

        for app in NSWorkspace.shared.runningApplications {
            if let id = app.bundleIdentifier { addID(id) }
            if let n = app.localizedName { addName(n) }
        }

        for dir in ["/opt/homebrew/Caskroom", "/opt/homebrew/Cellar", "/usr/local/Caskroom", "/usr/local/Cellar"] {
            for n in FS.list(dir) { addName(n) }
        }

        // Anything launchd currently knows about is, by definition, in use.
        let lc = Shell.out("/bin/launchctl", ["list"], timeout: 10)
        for line in lc.split(separator: "\n").dropFirst() {
            if let label = line.split(separator: "\t").last { addID(String(label)) }
        }
    }

    private func addID(_ id: String) {
        let l = id.lowercased()
        guard !l.isEmpty else { return }
        ids.insert(l)
        for c in l.split(separator: ".") {
            let n = FS.normalize(String(c))
            if n.count >= 4 && !Self.genericWords.contains(n) { idComponents.insert(n) }
        }
    }

    private func addName(_ n: String) {
        let x = FS.normalize(n.replacingOccurrences(of: ".app", with: ""))
        if x.count >= 3 { names.insert(x) }
    }

    private func addBundle(_ path: String) {
        // iOS/iPadOS apps installed on Apple Silicon keep the real bundle in Wrapper/
        for inner in FS.list(path + "/Wrapper") where inner.hasSuffix(".app") {
            addBundle(path + "/Wrapper/" + inner)
        }
        let file = (path as NSString).lastPathComponent
        addName((file as NSString).deletingPathExtension)
        guard let d = FS.plist(path + "/Contents/Info.plist") ?? FS.plist(path + "/Info.plist")
                ?? FS.plist(path + "/Resources/Info.plist") else { return }
        if let id = d["CFBundleIdentifier"] as? String { addID(id) }
        for k in ["CFBundleName", "CFBundleDisplayName", "CFBundleExecutable"] {
            if let v = d[k] as? String { addName(v) }
        }
    }

    /// true when `raw` (a bundle-id-like or plain folder name) belongs to something installed.
    func isKnown(_ raw: String) -> Bool {
        var n = raw
        for suffix in [".plist", ".savedState", ".binarycookies"] where n.hasSuffix(suffix) {
            n = String(n.dropLast(suffix.count))
        }
        // Strip "group." and Apple Team ID prefixes (e.g. "4R6749AYRE.com.pixelmator").
        if n.hasPrefix("group.") { n = String(n.dropFirst(6)) }
        if let dot = n.firstIndex(of: "."), n.distance(from: n.startIndex, to: dot) == 10,
           n[..<dot].allSatisfy({ $0.isUppercase || $0.isNumber }) {
            n = String(n[n.index(after: dot)...])
        }
        let lower = n.lowercased()
        let comps = lower.split(separator: ".").map(String.init)

        if comps.count >= 2 {
            if ids.contains(lower) { return true }
            for id in ids where lower.hasPrefix(id + ".") || id.hasPrefix(lower + ".") { return true }
            for c in comps.dropFirst() {
                let nc = FS.normalize(c)
                guard nc.count >= 4, !Self.genericWords.contains(nc) else { continue }
                if names.contains(nc) { return true }
                if nc.count >= 5 && names.contains(where: { $0.hasPrefix(nc) || $0.hasSuffix(nc) }) { return true }
            }
            return false
        }

        let nn = FS.normalize(n)
        if nn.count < 3 { return true } // too ambiguous to judge
        if names.contains(nn) || idComponents.contains(nn) { return true }
        if names.contains(where: { ($0.count >= 4 && nn.hasPrefix($0)) || (nn.count >= 4 && $0.hasPrefix(nn)) }) {
            return true
        }
        return false
    }
}

enum Installed {
    static func isWrappedIOSApp(_ path: String) -> Bool { FS.isDirectory(path + "/Wrapper") }

    static func appBundles(in dirs: [String], depth: Int) -> [String] {
        var out: [String] = []
        func walk(_ dir: String, _ d: Int) {
            for child in FS.list(dir) {
                let p = dir + "/" + child
                if child.hasSuffix(".app") {
                    out.append(p)
                } else if d > 0, !child.hasPrefix("."), FS.isDirectory(p) {
                    walk(p, d - 1)
                }
            }
        }
        for d in dirs { walk(d, depth) }
        return out
    }

    static func info(_ path: String) -> AppInfo {
        var d = FS.plist(path + "/Contents/Info.plist") ?? [:]
        if d.isEmpty, let inner = FS.list(path + "/Wrapper").first(where: { $0.hasSuffix(".app") }) {
            d = FS.plist(path + "/Wrapper/" + inner + "/Info.plist") ?? [:]
        }
        let fileName = ((path as NSString).lastPathComponent as NSString).deletingPathExtension
        return AppInfo(path: path,
                       bundleID: d["CFBundleIdentifier"] as? String,
                       name: (d["CFBundleDisplayName"] as? String) ?? fileName,
                       version: d["CFBundleShortVersionString"] as? String)
    }

    /// Support files an app leaves behind in the user's Library.
    /// Arquivos ligados a outro app instalado com o mesmo identificador ou nome ficam de fora
    /// (ex.: uma segunda cópia do mesmo app, ou Firefox e Firefox Developer Edition).
    static func relatedFiles(bundleID: String?, name: String, appPath: String? = nil) -> [String] {
        let h = FS.home + "/Library"
        var c: [String] = []
        let others = otherApps(excluding: appPath)
        let idShared = bundleID.map { id in others.contains { $0.bundleID == id } } ?? false
        let nameShared = others.contains { $0.name == name }
        if let id = bundleID, !id.isEmpty, !id.hasPrefix("com.apple."), !idShared {
            c += [
                "\(h)/Application Support/\(id)", "\(h)/Caches/\(id)", "\(h)/Preferences/\(id).plist",
                "\(h)/Containers/\(id)", "\(h)/Saved Application State/\(id).savedState",
                "\(h)/HTTPStorages/\(id)", "\(h)/HTTPStorages/\(id).binarycookies", "\(h)/WebKit/\(id)",
                "\(h)/Logs/\(id)", "\(h)/Cookies/\(id).binarycookies", "\(h)/Application Scripts/\(id)",
            ]
            let lid = id.lowercased()
            for f in FS.list("\(h)/Preferences/ByHost") where f.lowercased().hasPrefix(lid + ".") {
                c.append("\(h)/Preferences/ByHost/\(f)")
            }
            for f in FS.list("\(h)/Preferences") where f.lowercased().hasPrefix(lid + ".") && f.hasSuffix(".plist") {
                c.append("\(h)/Preferences/\(f)")
            }
            for f in FS.list("\(h)/LaunchAgents") where f.lowercased().hasPrefix(lid + ".") {
                c.append("\(h)/LaunchAgents/\(f)")
            }
            for f in FS.list("\(h)/Group Containers") where f.lowercased().hasSuffix("." + lid) {
                c.append("\(h)/Group Containers/\(f)")
            }
        }
        if name.count >= 3, !nameShared {
            c += ["\(h)/Application Support/\(name)", "\(h)/Caches/\(name)", "\(h)/Logs/\(name)"]
        }
        var seen = Set<String>()
        return c.filter { FS.exists($0) && !Safety.isProtected($0) && seen.insert($0).inserted }
    }

    private static let cacheLock = NSLock()
    private nonisolated(unsafe) static var appCache: (date: Date, apps: [AppInfo]) = (.distantPast, [])

    /// Apps instalados (exceto o informado), em cache por 60 s para não varrer o disco a cada item.
    static func otherApps(excluding path: String?) -> [AppInfo] {
        cacheLock.lock()
        if Date().timeIntervalSince(appCache.date) > 60 {
            let dirs = ["/Applications", FS.home + "/Applications", "/System/Applications"]
            appCache = (Date(), appBundles(in: dirs, depth: 2).map(info))
        }
        let apps = appCache.apps
        cacheLock.unlock()
        let me = path.map { URL(fileURLWithPath: $0).standardizedFileURL.path }
        return apps.filter { URL(fileURLWithPath: $0.path).standardizedFileURL.path != me }
    }
}
