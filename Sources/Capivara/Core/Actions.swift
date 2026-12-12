import Foundation
import AppKit

struct ActionFailure: Identifiable {
    let id = UUID()
    var finding: Finding
    var reason: String
    var needsAdmin: Bool
}

struct ActionResult {
    var succeeded = Set<UUID>()
    var failures: [ActionFailure] = []
}

/// O que aconteceu numa ação: quantos itens deram certo e o que falhou.
struct ActionReport: Identifiable {
    let id = UUID()
    var title: String
    var succeeded: Int
    var failures: [ActionFailure]
    var needsAdmin: Bool { failures.contains(where: \.needsAdmin) }
}

enum Actions {
    static func describe(_ f: Finding) -> [String] {
        switch f.action {
        case .trash:
            return ["Mover para a Lixeira: " + FS.tilde(f.path ?? "?")]
        case .uninstallApp:
            return (["Mover para a Lixeira: " + FS.tilde(f.path ?? "?")] + f.extraPaths.map { "Mover para a Lixeira: " + FS.tilde($0) })
        case .emptyTrash:
            return ["Apagar DEFINITIVAMENTE todo o conteúdo da Lixeira (não dá para desfazer)"]
        case let .disableLaunchItem(label, domain):
            let adm = domain == .userAgent ? "" : " (pede senha de administrador)"
            return ["Descarregar \(label) do launchd e mover \(FS.tilde(f.path ?? "?")) para a Lixeira\(adm)"]
        case .killProcess:
            return ["Encerrar o processo PID \(f.pid ?? 0) (sinal TERM)"]
        case .none, .openURL:
            return []
        }
    }

    // MARK: - Normal (user-level) execution

    /// Pode rodar fora da thread principal. Esvaziar a Lixeira roda primeiro,
    /// para não apagar definitivamente o que este mesmo lote acabou de mover para lá.
    static func perform(_ items: [Finding]) -> ActionResult {
        var r = ActionResult()
        let ordered = items.filter { $0.action == .emptyTrash } + items.filter { $0.action != .emptyTrash }
        for f in ordered {
            switch f.action {
            case .trash:
                handle(f, trash(f.path.map { [$0] } ?? []), into: &r)
            case .uninstallApp:
                if let p = f.path { quitApp(at: p) }
                unloadAgents(f.extraPaths)
                handle(f, trash((f.path.map { [$0] } ?? []) + f.extraPaths), into: &r)
            case .emptyTrash:
                handle(f, emptyTrash(), into: &r)
            case let .disableLaunchItem(_, domain):
                guard let p = f.path else {
                    r.failures.append(ActionFailure(finding: f, reason: "Caminho desconhecido.", needsAdmin: false)); continue
                }
                if domain == .userAgent {
                    Shell.run("/bin/launchctl", ["bootout", "gui/\(getuid())", p], timeout: 15)
                    handle(f, trash([p]), into: &r)
                } else {
                    r.failures.append(ActionFailure(finding: f, reason: "Item do sistema: requer administrador.", needsAdmin: true))
                }
            case .killProcess:
                guard let pid = f.pid else { continue }
                guard samePID(pid, f.path) else {
                    // O PID não existe mais ou foi reaproveitado por outro programa: não encerra nada.
                    r.succeeded.insert(f.id); continue
                }
                if kill(pid, SIGTERM) == 0 {
                    r.succeeded.insert(f.id)
                } else {
                    let e = errno
                    if e == ESRCH { r.succeeded.insert(f.id) } // already gone
                    else {
                        r.failures.append(ActionFailure(finding: f, reason: String(cString: strerror(e)), needsAdmin: e == EPERM))
                    }
                }
            case .none, .openURL:
                break
            }
        }
        return r
    }

    private static func handle(_ f: Finding, _ res: (ok: Bool, reason: String, admin: Bool), into r: inout ActionResult) {
        if res.ok { r.succeeded.insert(f.id) }
        else { r.failures.append(ActionFailure(finding: f, reason: res.reason, needsAdmin: res.admin)) }
    }

    private static func trash(_ paths: [String]) -> (ok: Bool, reason: String, admin: Bool) {
        var errors: [String] = []
        var admin = false
        for p in paths where FS.exists(p) {
            if Safety.isProtected(p) {
                errors.append("\(FS.tilde(p)): caminho protegido"); continue
            }
            do {
                try FS.fm.trashItem(at: URL(fileURLWithPath: p), resultingItemURL: nil)
            } catch {
                let ns = error as NSError
                if ns.code == NSFileWriteNoPermissionError || ns.code == NSFileReadNoPermissionError
                    || (ns.domain == NSPOSIXErrorDomain && (ns.code == Int(EACCES) || ns.code == Int(EPERM))) {
                    admin = true
                }
                errors.append("\(FS.tilde(p)): \(ns.localizedDescription)")
            }
        }
        return (errors.isEmpty, errors.joined(separator: "\n"), admin)
    }

    private static func emptyTrash() -> (ok: Bool, reason: String, admin: Bool) {
        let t = FS.home + "/.Trash"
        if let items = FS.tryList(t) {
            var failed = 0
            for i in items where (try? FS.fm.removeItem(atPath: t + "/" + i)) == nil {
                failed += 1
            }
            if failed == 0 { return (true, "", false) }
        }
        // Fallback: ask Finder (macOS will ask once for Automation permission).
        let err: NSDictionary? = onMain {
            var e: NSDictionary?
            NSAppleScript(source: "tell application \"Finder\" to empty trash")?.executeAndReturnError(&e)
            return e
        }
        if let err {
            return (false, (err[NSAppleScript.errorMessage] as? String) ?? "Falha ao esvaziar a Lixeira", false)
        }
        return (true, "", false)
    }

    private static func quitApp(at path: String) {
        let url = URL(fileURLWithPath: path).standardizedFileURL
        let quit: Bool = onMain {
            var any = false
            for app in NSWorkspace.shared.runningApplications where app.bundleURL?.standardizedFileURL == url {
                app.terminate()
                any = true
            }
            return any
        }
        if quit { Thread.sleep(forTimeInterval: 0.5) }
    }

    /// Descarrega do launchd os LaunchAgents do usuário antes de movê-los para a Lixeira.
    private static func unloadAgents(_ paths: [String]) {
        for p in paths where p.hasPrefix(FS.home + "/Library/LaunchAgents/") && FS.exists(p) {
            Shell.run("/bin/launchctl", ["bootout", "gui/\(getuid())", p], timeout: 15)
        }
    }

    /// O PID ainda pertence ao mesmo executável que foi analisado?
    static func samePID(_ pid: Int32, _ path: String?) -> Bool {
        guard kill(pid, 0) == 0 || errno == EPERM else { return false } // não existe mais
        guard let path else { return true }
        var buf = [CChar](repeating: 0, count: 4096)
        guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return true } // sem permissão para ler: mantém
        return String(cString: buf) == path
    }

    private static func onMain<T>(_ work: @MainActor () -> T) -> T {
        if Thread.isMainThread { return MainActor.assumeIsolated(work) }
        return DispatchQueue.main.sync { MainActor.assumeIsolated(work) }
    }

    // MARK: - Administrator execution (one password prompt for the whole batch)

    static func performAsAdmin(_ items: [Finding]) -> ActionResult {
        var cmds: [String] = []
        let trashDir = FS.home + "/.Trash"
        let stamp = Int(Date().timeIntervalSince1970)
        var n = 0
        func mv(_ p: String) -> String? {
            guard FS.exists(p), !Safety.isProtected(p) else { return nil }
            // Destino único por item: nunca sobrescreve nada que já esteja na Lixeira.
            n += 1
            let dest = trashDir + "/" + (p as NSString).lastPathComponent + " (Capivara \(stamp)-\(n))"
            return "/bin/mv -n \(Shell.q(p)) \(Shell.q(dest))"
        }
        for f in items {
            switch f.action {
            case .trash:
                if let p = f.path, let c = mv(p) { cmds.append(c) }
            case .uninstallApp:
                for p in [f.path].compactMap({ $0 }) + f.extraPaths { if let c = mv(p) { cmds.append(c) } }
            case let .disableLaunchItem(_, domain):
                guard let p = f.path else { continue }
                let target = domain == .daemon ? "system" : "gui/\(getuid())"
                cmds.append("/bin/launchctl bootout \(target) \(Shell.q(p)) 2>/dev/null; true")
                if let c = mv(p) { cmds.append(c) }
            case .killProcess:
                if let pid = f.pid, samePID(pid, f.path) { cmds.append("/bin/kill -TERM \(pid)") }
            default: break
            }
        }
        var r = ActionResult()
        var res = (ok: true, message: "")
        if !cmds.isEmpty { res = Shell.runAsAdmin(cmds.joined(separator: "; ")) }
        if !cmds.isEmpty && res.ok { Thread.sleep(forTimeInterval: 0.3) }
        for f in items {
            let done: Bool
            switch f.action {
            case .killProcess: done = f.pid.map { !samePID($0, f.path) } ?? false
            case .uninstallApp: done = ([f.path].compactMap { $0 } + f.extraPaths).allSatisfy { !FS.exists($0) }
            default: done = f.path.map { !FS.exists($0) } ?? false
            }
            if done { r.succeeded.insert(f.id) }
            else {
                let reason = !res.ok ? res.message
                    : (f.path.map(Safety.isProtected) ?? false) ? "Caminho protegido." : "Não foi possível concluir."
                r.failures.append(ActionFailure(finding: f, reason: reason, needsAdmin: false))
            }
        }
        return r
    }
}
