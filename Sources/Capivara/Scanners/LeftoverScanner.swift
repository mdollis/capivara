import Foundation

enum LeftoverScanner {
    /// Folder names in Application Support that belong to macOS itself.
    static let systemNames: Set<String> = [
        "addressbook", "callhistorydb", "callhistorytransactions", "clouddocs", "crashreporter", "knowledge",
        "mobilesync", "syncservices", "dock", "icdd", "icloud", "fileprovider", "animoji", "diskimages",
        "applemediaservices", "accounts", "cloudkit", "differentialprivacy", "networkserviceproxy",
        "familycircle", "homeenergyd", "contacts", "siri", "maps", "photos", "tipsd", "quicklook", "shortcuts",
        "stocks", "weather", "news", "podcasts", "music", "tv", "books", "notes", "reminders", "freeform",
        "passkit", "wallet", "storeservices", "assistant", "audiounits", "avfoundation", "screentime",
        "backgroundtaskmanagement", "knowledgec", "biome", "callservices", "identityservices", "trial",
        "dmd", "sharedfilelist", "spotlight", "systempreferences", "audio", "videoconference", "plug-ins",
        "plugins", "scripting additions", "printers", "mobileassetsupport", "ubiquity", "appleintelligence",
        "metal", "livefsd", "dictionaries", "voiceover", "speech", "inputmethods", "keyboard services", "imagecapture",
    ].reduce(into: Set<String>()) { $0.insert(FS.normalize($1)) }

    static func isSystemItem(_ name: String) -> Bool {
        let l = name.lowercased()
        if l.hasPrefix(".") || l.hasPrefix("com.apple") || l.hasPrefix("group.com.apple") || l.hasPrefix("systemgroup.")
            || l.hasPrefix("apple") || l.hasPrefix("org.cups") || l == "bytehost" || l == "byhost" { return true }
        let n = FS.normalize(name)
        if systemNames.contains(n) { return true }
        // A matching system binary or framework means it's an OS component.
        let base = name.replacingOccurrences(of: ".plist", with: "")
        for dir in ["/usr/libexec", "/usr/sbin", "/usr/bin", "/System/Library/CoreServices"] where FS.exists(dir + "/" + base) {
            return true
        }
        for dir in ["/System/Library/PrivateFrameworks", "/System/Library/Frameworks"]
            where FS.exists(dir + "/" + base + ".framework") { return true }
        return false
    }

    static func scan(_ r: Reporter) -> [Finding] {
        let index = InstalledIndex(reporter: r)
        let h = FS.home
        let recent = Date().addingTimeInterval(-14 * 86_400)
        var out: [Finding] = []

        func check(_ dir: String, group: String, requireDNS: Bool, suffix: String? = nil, admin: Bool = false) {
            r.report("Verificando \(FS.tilde(dir))…", force: true)
            for name in FS.list(dir) {
                if let suffix, !name.hasSuffix(suffix) { continue }
                if isSystemItem(name) { continue }
                let isDNS = name.split(separator: ".").count >= 3
                if requireDNS && !isDNS { continue }
                if index.isKnown(name) { continue }
                let p = dir + "/" + name
                if let m = FS.modified(p), m > recent { continue } // something still writes here
                r.report("Medindo \(name)…")
                let s = FS.size(p)
                let conf = isDNS ? "provável" : "possível (confira o nome)"
                out.append(Finding(group: group, title: name,
                                   detail: "Nenhum app instalado corresponde a este item. Última alteração: \(FS.date(FS.modified(p))). Resíduo \(conf)." + (admin ? " Requer administrador." : ""),
                                   path: p, size: s, severity: .low, action: .trash, preselected: false))
            }
        }

        check("\(h)/Library/Application Support", group: "Suporte de apps (usuário)", requireDNS: false)
        check("\(h)/Library/Containers", group: "Containers de apps removidos", requireDNS: true)
        check("\(h)/Library/Preferences", group: "Preferências órfãs", requireDNS: true, suffix: ".plist")
        check("\(h)/Library/Saved Application State", group: "Estados de janela salvos", requireDNS: true, suffix: ".savedState")
        check("\(h)/Library/HTTPStorages", group: "Cookies/armazenamento web de apps", requireDNS: true)
        check("\(h)/Library/WebKit", group: "Cookies/armazenamento web de apps", requireDNS: true)
        check("\(h)/Library/Application Scripts", group: "Containers de apps removidos", requireDNS: true)
        check("/Library/Application Support", group: "Suporte de apps (sistema)", requireDNS: false, admin: true)
        check("/Library/PrivilegedHelperTools", group: "Ferramentas privilegiadas órfãs", requireDNS: true, admin: true)

        // Launch items pointing at programs that no longer exist
        r.report("Verificando itens de inicialização quebrados…", force: true)
        let launchDirs: [(String, LaunchDomain)] = [
            ("\(h)/Library/LaunchAgents", .userAgent), ("/Library/LaunchAgents", .globalAgent), ("/Library/LaunchDaemons", .daemon),
        ]
        for (dir, domain) in launchDirs {
            for name in FS.list(dir) where name.hasSuffix(".plist") {
                let p = dir + "/" + name
                guard let item = LaunchItem(path: p), let prog = item.executable,
                      prog.hasPrefix("/"), !FS.exists(prog) else { continue }
                // Disco externo desmontado ou pasta protegida sem permissão: não dá para afirmar que sumiu.
                let parent = (prog as NSString).deletingLastPathComponent
                if prog.hasPrefix("/Volumes/") || (FS.exists(parent) && FS.tryList(parent) == nil) { continue }
                out.append(Finding(group: "Itens de inicialização quebrados", title: item.label,
                                   detail: "Tenta executar \(FS.tilde(prog)), que não existe mais — sobra de desinstalação.",
                                   path: p, severity: .low, action: .disableLaunchItem(label: item.label, domain: domain),
                                   preselected: false))
            }
        }
        return out
    }
}

struct LaunchItem {
    var path: String
    var label: String
    var program: String?
    var args: [String]
    var runAtLoad: Bool
    var keepAlive: Bool

    static let interpreters: Set<String> = ["sh", "bash", "zsh", "perl", "ruby", "osascript", "node", "php", "python", "python3", "env", "tclsh"]

    init?(path: String) {
        guard let d = FS.plist(path) else { return nil }
        self.path = path
        label = (d["Label"] as? String) ?? ((path as NSString).lastPathComponent as NSString).deletingPathExtension
        args = (d["ProgramArguments"] as? [String]) ?? []
        program = (d["Program"] as? String) ?? args.first
        runAtLoad = (d["RunAtLoad"] as? Bool) ?? false
        keepAlive = (d["KeepAlive"] as? Bool) ?? (d["KeepAlive"] != nil)
    }

    var isInterpreter: Bool {
        guard let program else { return false }
        let n = (program as NSString).lastPathComponent
        return Self.interpreters.contains(n) || n.hasPrefix("python")
    }

    /// Inline code passed with -c / -e, if any.
    var inlineCode: String? {
        guard isInterpreter else { return nil }
        if let i = args.firstIndex(where: { $0 == "-c" || $0 == "-e" }), i + 1 < args.count { return args[i + 1] }
        return nil
    }

    /// The file actually executed (the script for interpreters).
    var executable: String? {
        guard let program else { return nil }
        if isInterpreter {
            if inlineCode != nil { return program }
            return args.dropFirst().first(where: { !$0.hasPrefix("-") && $0.hasPrefix("/") }) ?? program
        }
        return program
    }
}
