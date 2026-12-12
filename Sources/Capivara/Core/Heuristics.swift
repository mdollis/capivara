import Foundation

enum Heuristics {
    /// Processos do macOS cujo encerramento derruba a sessão ou o sistema.
    static let criticalProcesses: Set<String> = [
        "kernel_task", "launchd", "WindowServer", "loginwindow", "logd", "opendirectoryd", "configd",
        "coreservicesd", "securityd", "syspolicyd", "cfprefsd", "distnoted", "notifyd", "powerd",
        "UserEventAgent", "mds", "fseventsd", "diskarbitrationd", "coreaudiod", "trustd", "tccd",
        "runningboardd", "SystemUIServer", "Dock", "Finder", "ControlCenter",
    ]

    /// Hidden folders commonly used by legitimate developer tools.
    static let devDotDirs: Set<String> = [
        ".vscode", ".cursor", ".nvm", ".cargo", ".rustup", ".local", ".bun", ".deno", ".npm", ".pyenv", ".rbenv",
        ".sdkman", ".docker", ".orbstack", ".claude", ".codex", ".gradle", ".m2", ".oh-my-zsh", ".volta", ".asdf",
        ".config", ".cache", ".git", ".swiftpm", ".build", ".gem", ".rd", ".colima", ".jenv", ".fnm", ".pnpm",
        ".yarn", ".kube", ".terraform.d", ".dotnet", ".android", ".windsurf", ".antigravity", ".zed",
    ]

    static func suspiciousLocation(_ path: String) -> String? {
        let tmp = ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/"]
        if tmp.contains(where: path.hasPrefix) { return "roda a partir de pasta temporária" }
        if path.hasPrefix("/Users/Shared/") { return "roda a partir de /Users/Shared" }
        let comps = path.split(separator: "/").dropLast()
        for c in comps where c.hasPrefix(".") && c != "." && c != ".." && !devDotDirs.contains(String(c)) {
            return "fica em pasta oculta (\(c))"
        }
        return nil
    }

    /// Basic indicators of known adware / malware families on macOS (not exhaustive).
    static let malware: [String] = [
        "mackeeper", "zeobit", "genieo", "vsearch", "crossrider", "mughthesec", "pirrit", "shlayer",
        "bundlore", "adload", "searchmine", "searchbaron", "safefinder", "advancedmaccleaner", "pcvark",
        "macsearch", "searchmarquis", "chumsearch", "installcore", "operatorinstaller", "atomicstealer",
        "cuckoostealer", "xcsset", "silversparrow", "dazzlespy", "cloudmensis", "rustbucket",
        "macstealer", "metastealer", "banshee", "cthulhustealer", "poseidonstealer", "xmrig",
    ]

    static let miners: [String] = [
        "xmrig", "minerd", "cpuminer", "cgminer", "bfgminer", "ethminer", "nbminer", "trex", "xmrstak",
        "nicehash", "phoenixminer", "lolminer", "gminer", "teamredminer", "srbminer",
    ]

    /// Monitoring / stalkerware / employee-tracking software.
    static let spyware: [String] = [
        "flexispy", "mspy", "spyrix", "refog", "webwatcher", "hoverwatch", "kidlogger", "elitekeylogger", "aobo",
        "teramind", "activtrak", "hubstaff", "timedoctor", "veriato", "interguard", "kickidler", "realtimespy",
        "spytech", "perfectkeylogger", "keylogger", "imonitor", "spyagent", "workpuls", "insightful", "controlio",
        "clevercontrol", "staffcop", "pctattletale", "monitask", "desktime", "currentware", "sentrypc",
    ]

    static let remoteAccess: [String] = [
        "teamviewer", "anydesk", "rustdesk", "splashtop", "logmein", "gotomypc", "screenconnect", "connectwise",
        "bomgar", "beyondtrust", "remotepc", "chromeremotedesktop", "remotedesktophost", "parsec", "ammyy",
        "supremo", "netsupport", "dameware", "realvnc", "tightvnc", "jumpdesktop", "nomachine", "zohoassist",
        "getscreen", "dwservice", "meshagent", "ateraagent", "ninjarmm", "kaseya",
    ]

    static func match(_ s: String, _ list: [String]) -> String? {
        let n = FS.normalize(s)
        return list.first { n.contains($0) }
    }
}

enum Safety {
    /// Paths that must never be removed, no matter what a scanner says.
    static func isProtected(_ raw: String) -> Bool {
        let p = (raw as NSString).standardizingPath
        let h = FS.home
        let exact: Set<String> = [
            "/", "/Applications", "/System", "/Library", "/Users", "/usr", "/bin", "/sbin", "/private", "/etc",
            "/var", "/opt", "/Volumes", "/cores", h, h + "/Library", h + "/Documents", h + "/Desktop",
            h + "/Downloads", h + "/Pictures", h + "/Movies", h + "/Music", h + "/Applications",
            h + "/Library/Application Support", h + "/Library/Caches", h + "/Library/Preferences",
            h + "/Library/Containers", h + "/Library/Group Containers", h + "/Library/LaunchAgents",
            h + "/Library/Logs", h + "/Library/Mail", h + "/Library/Keychains", h + "/.Trash",
            "/Library/LaunchDaemons", "/Library/LaunchAgents", "/Library/Application Support",
            "/Library/PrivilegedHelperTools", "/Library/Preferences",
        ]
        if exact.contains(p) { return true }
        if p.hasPrefix("/System/") || p.hasPrefix("/bin/") || p.hasPrefix("/sbin/") { return true }
        if p.hasPrefix("/usr/") && !p.hasPrefix("/usr/local/") { return true }
        if p.hasPrefix(h + "/Library/Keychains") { return true }
        return false
    }
}
