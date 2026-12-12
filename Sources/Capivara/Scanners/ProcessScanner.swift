import Foundation
import Darwin

struct ProcInfo {
    var pid: Int32
    var uid: uid_t
    var cpu: Double
    var mem: Double
    var rss: Int64
    var path: String
    var name: String
}

struct NetInfo {
    var remotes = Set<String>()
    var listening: [String] = []
}

enum ProcessScanner {
    static func scan(_ r: Reporter) -> [Finding] {
        r.report("Listando processos…", force: true)
        let procs = listProcesses()
        r.report("Mapeando conexões de rede…", force: true)
        let net = connections()

        var alerts: [Finding] = []
        var cpuTop: [Finding] = []
        var memTop: [Finding] = []
        var netList: [Finding] = []

        for p in procs where p.pid > 1 {
            r.report("Analisando \(p.name)…")
            var sev: Severity = .ok
            var reasons: [String] = []
            func raise(_ s: Severity, _ why: String) { sev = max(sev, s); reasons.append(why) }

            let isAbs = p.path.hasPrefix("/")
            let sign = isAbs ? CodeSign.check(p.path) : SignInfo(kind: .apple)
            let n = net[p.pid]
            let hasNet = !(n?.remotes.isEmpty ?? true) || !(n?.listening.isEmpty ?? true)
            let loc = isAbs ? Heuristics.suspiciousLocation(p.path) : nil

            if isAbs && !FS.exists(p.path) { raise(.high, "o executável foi apagado do disco depois de iniciar") }
            switch sign.kind {
            case .unsigned: raise(hasNet || loc != nil ? .high : .medium, "executável sem assinatura")
            case .invalid: raise(.high, "assinatura inválida")
            case .adhoc:
                let dev = p.path.hasPrefix("/opt/homebrew/") || p.path.hasPrefix("/usr/local/") || p.path.contains("/node_modules/")
                    || p.path.hasPrefix(FS.home + "/.") || p.path.contains("/.build/") || p.path.contains("/DerivedData/")
                if !dev { raise(loc != nil ? .high : .low, "sem identidade de desenvolvedor verificada") }
            default: break
            }
            if let loc { raise(sign.kind == .signed || sign.kind == .apple ? .low : .high, loc) }
            let nn = FS.normalize(p.name)
            if sign.kind != .apple { // Apple's own binaries can share names with third-party tools (e.g. parsecd)
                if let m = Heuristics.miners.first(where: { nn.hasPrefix($0) }) { raise(.high, "nome de minerador de criptomoeda (\(m))") }
                if let m = Heuristics.match(p.path, Heuristics.spyware) { raise(.high, "software de monitoramento/espionagem (\(m))") }
                if let m = Heuristics.match(p.path, Heuristics.malware) { raise(.high, "nome associado a malware (\(m))") }
                if let m = Heuristics.match(p.path, Heuristics.remoteAccess) { raise(.medium, "acesso remoto em execução (\(m))") }
            }
            if p.cpu >= 80 {
                raise(sign.kind == .apple || sign.kind == .signed ? .low : .high, String(format: "CPU muito alta (%.0f%%)", p.cpu))
            }
            if let l = n?.listening, !l.isEmpty, sign.kind != .apple, sign.kind != .signed {
                raise(.medium, "aceita conexões de rede (\(l.prefix(3).joined(separator: ", ")))")
            }

            let user = getpwuid(p.uid).map { String(cString: $0.pointee.pw_name) } ?? "?"
            var detail = String(format: "CPU %.1f%% • Memória %@ • usuário %@ • %@", p.cpu, FS.fmt(p.rss), user, sign.text)
            if let n, !n.remotes.isEmpty {
                detail += " • \(n.remotes.count) conexões: " + n.remotes.sorted().prefix(4).joined(separator: ", ")
            }
            if !reasons.isEmpty { detail += " • ⚠︎ " + reasons.joined(separator: "; ") }
            let title = "\(p.name)  (PID \(p.pid))"

            // Processos essenciais do macOS não podem ser marcados para encerrar.
            let critical = Heuristics.criticalProcesses.contains(p.name) && sign.kind == .apple
            func make(_ group: String) -> Finding {
                Finding(group: group, title: title, detail: detail, path: isAbs ? p.path : nil, size: p.rss,
                        severity: sev, action: critical ? .none : .killProcess, pid: p.pid)
            }
            if sev >= .low { alerts.append(make("Processos com alertas")) }
            if hasNet && !(n?.remotes.isEmpty ?? true) { netList.append(make("Conectados à internet agora")) }
            cpuTop.append(make("Maior consumo de CPU"))
            memTop.append(make("Maior uso de memória"))
        }

        let cpuSorted = zip(cpuTop, procs.filter { $0.pid > 1 }).sorted { $0.1.cpu > $1.1.cpu }
            .prefix(15).filter { $0.1.cpu >= 0.5 }.map { $0.0 }
        let memSorted = memTop.sorted { $0.size > $1.size }.prefix(15)
        let netSorted = netList.sorted { $0.severity == $1.severity ? $0.title < $1.title : $0.severity > $1.severity }
        var note: [Finding] = []
        if getuid() != 0 {
            note.append(Finding(group: "Sobre esta análise", title: "Conexões de rede: apenas processos do seu usuário",
                                detail: "Por segurança o macOS só mostra as conexões dos processos do seu usuário. Processos do sistema (root) aparecem nas outras listas.",
                                severity: .info))
        }
        return alerts.sorted { $0.severity > $1.severity } + Array(cpuSorted) + Array(memSorted) + netSorted + note
    }

    static func listProcesses() -> [ProcInfo] {
        var out: [ProcInfo] = []
        let ps = Shell.out("/bin/ps", ["-axo", "pid=,uid=,%cpu=,%mem=,rss=,comm="])
        for line in ps.split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 5, omittingEmptySubsequences: true)
            guard parts.count == 6, let pid = Int32(parts[0]), pid != getpid(), let uid = UInt32(parts[1]) else { continue }
            let comm = String(parts[5])
            var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
            let len = proc_pidpath(pid, &buf, UInt32(buf.count))
            let path = len > 0 ? String(cString: buf) : comm
            var name = (path as NSString).lastPathComponent
            if let r = path.range(of: ".app/") {
                let appName = ((String(path[..<r.lowerBound]) as NSString).lastPathComponent)
                if appName != name { name = "\(name) [\(appName)]" }
            }
            out.append(ProcInfo(pid: pid, uid: uid, cpu: Double(parts[2]) ?? 0, mem: Double(parts[3]) ?? 0,
                                rss: (Int64(parts[4]) ?? 0) * 1024, path: path, name: name))
        }
        return out
    }

    static func connections() -> [Int32: NetInfo] {
        var map: [Int32: NetInfo] = [:]
        let out = Shell.out("/usr/sbin/lsof", ["-nP", "-i", "-F", "pnT"], timeout: 25)
        var cur: Int32 = -1
        var lastName = ""
        for line in out.split(separator: "\n") {
            guard let f = line.first else { continue }
            let v = String(line.dropFirst())
            switch f {
            case "p":
                cur = Int32(v) ?? -1
            case "n":
                lastName = v
                if let arrow = v.range(of: "->") {
                    let remote = String(v[arrow.upperBound...])
                    let host = remote.hasPrefix("[") ? String(remote.split(separator: "]").first?.dropFirst() ?? "")
                                                     : String(remote.split(separator: ":").first ?? "")
                    if !host.hasPrefix("127.") && host != "::1" && !host.isEmpty { map[cur, default: NetInfo()].remotes.insert(host) }
                }
            case "T":
                if v == "ST=LISTEN" { map[cur, default: NetInfo()].listening.append(lastName) }
            default:
                break
            }
        }
        return map
    }
}
