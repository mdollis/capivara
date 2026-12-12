import Foundation
import AppKit

enum SecurityScanner {
    static let gProtections = "Proteções do sistema"
    static let gLaunch = "Itens de inicialização automática"
    static let gSpy = "Espionagem, monitoramento e acesso remoto"
    static let gPrivacy = "Permissões de privacidade concedidas"
    static let gBrowser = "Extensões de navegador"
    static let gNetwork = "Rede: proxy, DNS, hosts e compartilhamentos"
    static let gCerts = "Certificados e perfis de configuração"
    static let gExt = "Extensões de sistema e kernel"
    static let gHidden = "Executáveis em locais suspeitos"
    static let gApps = "Apps com assinatura problemática"

    static let fdaURL = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"

    static func scan(_ r: Reporter) -> [Finding] {
        var out: [Finding] = []
        r.report("Verificando proteções do sistema…", force: true); out += protections()
        r.report("Analisando itens de inicialização…", force: true); out += launchItems()
        r.report("Procurando software espião e de acesso remoto…", force: true); out += spyAndRemote()
        r.report("Lendo permissões de privacidade…", force: true); out += privacy()
        r.report("Analisando extensões de navegador…", force: true); out += browserExtensions()
        r.report("Verificando rede…", force: true); out += network()
        r.report("Verificando certificados e perfis…", force: true); out += certsAndProfiles()
        r.report("Listando extensões de sistema…", force: true); out += extensions()
        r.report("Procurando executáveis escondidos…", force: true); out += hiddenExecutables(r)
        r.report("Verificando assinaturas dos apps…", force: true); out += appSignatures(r)
        return out
    }

    // MARK: - System protections

    static func protections() -> [Finding] {
        var out: [Finding] = []
        func add(_ title: String, _ ok: Bool?, okText: String, badText: String, bad: Severity, url: String? = nil) {
            guard let ok else { return }
            out.append(Finding(group: gProtections, title: title, detail: ok ? okText : badText,
                               severity: ok ? .ok : bad, action: (!ok && url != nil) ? .openURL(url!) : .none))
        }
        let sip = Shell.out("/usr/bin/csrutil", ["status"])
        add("Proteção da Integridade do Sistema (SIP)", sip.isEmpty ? nil : sip.contains("enabled"),
            okText: "Ativada — arquivos do sistema protegidos contra alteração",
            badText: "DESATIVADA — malware pode alterar o sistema. Reative pelo modo de recuperação (csrutil enable).", bad: .high)

        let gk = Shell.run("/usr/sbin/spctl", ["--status"])
        let gkText = gk.out + gk.err
        add("Gatekeeper", gkText.isEmpty ? nil : gkText.contains("enabled"),
            okText: "Ativado — só abre apps verificados",
            badText: "DESATIVADO — apps não verificados abrem sem aviso. Rode: sudo spctl --master-enable", bad: .high)

        let fv = Shell.out("/usr/bin/fdesetup", ["status"])
        add("FileVault (criptografia do disco)", fv.isEmpty ? nil : fv.contains("On"),
            okText: "Ativado — seus dados estão criptografados",
            badText: "Desativado — quem tiver acesso físico ao Mac pode ler seus arquivos", bad: .medium,
            url: "x-apple.systempreferences:com.apple.preference.security?FDE")

        let fw = Shell.out("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"])
        add("Firewall do macOS", fw.isEmpty ? nil : (fw.contains("enabled") || fw.contains("State = 1") || fw.contains("State = 2")),
            okText: "Ativado", badText: "Desativado — recomendável ativar, principalmente em redes públicas", bad: .low,
            url: "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall")

        if let su = FS.plist("/Library/Preferences/com.apple.SoftwareUpdate.plist") {
            let critical = (su["CriticalUpdateInstall"] as? Bool) ?? true
            let config = (su["ConfigDataInstall"] as? Bool) ?? true
            add("Atualizações de segurança automáticas", critical && config,
                okText: "Ativadas (XProtect e respostas de segurança são instaladas sozinhas)",
                badText: "Desativadas — o antivírus embutido (XProtect) pode ficar desatualizado", bad: .medium,
                url: "x-apple.systempreferences:com.apple.Software-Update-Settings.extension")
        }
        let xp = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
        if let v = FS.plist(xp)?["CFBundleShortVersionString"] as? String {
            out.append(Finding(group: gProtections, title: "XProtect (antimalware embutido da Apple)",
                               detail: "Versão das assinaturas: \(v) • atualizado em \(FS.date(FS.modified(xp)))", severity: .ok))
        }
        return out
    }

    // MARK: - Persistence

    static func evaluate(_ item: LaunchItem, domain: LaunchDomain) -> (Severity, [String]) {
        var sev: Severity = .ok
        var reasons: [String] = []
        func raise(_ s: Severity, _ why: String) { sev = max(sev, s); reasons.append(why) }

        let haystack = item.label + " " + (item.program ?? "") + " " + item.args.joined(separator: " ")
        if let code = item.inlineCode {
            raise(.medium, "executa comando embutido: \(code.prefix(120))")
            let l = code.lowercased()
            if ["curl", "wget", "base64", "/dev/tcp", "nc ", "eval", "osascript", "| sh", "|sh", "| bash"].contains(where: l.contains) {
                raise(.high, "baixa ou decodifica código ao iniciar (padrão comum de malware)")
            }
        }

        var sign = SignInfo(kind: .missing)
        if let exe = item.executable, exe.hasPrefix("/") {
            if !FS.exists(exe) {
                raise(.low, "programa não existe mais (sobra de desinstalação)")
            } else if FS.isMachO(exe) || exe.contains(".app/") {
                sign = CodeSign.check(exe)
                switch sign.kind {
                case .apple, .missing: break
                case .signed: raise(.info, sign.text)
                case .adhoc:
                    let brew = exe.hasPrefix("/opt/homebrew/") || exe.hasPrefix("/usr/local/")
                    raise(brew ? .low : .medium, sign.text)
                case .unsigned: raise(.high, sign.text)
                case .invalid: raise(.high, sign.text)
                }
            } else {
                raise(.low, "executa um script: \(FS.tilde(exe))")
            }
            if let loc = Heuristics.suspiciousLocation(exe) {
                raise((sign.kind == .signed || sign.kind == .apple) ? .medium : .high, loc)
            }
        }
        if item.label.lowercased().hasPrefix("com.apple.") && sign.kind != .apple && domain != .daemon {
            raise(.high, "usa nome da Apple sem ser assinado pela Apple (disfarce)")
        }
        if sign.kind == .apple { return (sev, reasons) }
        if let m = Heuristics.match(haystack, Heuristics.malware) { raise(.high, "nome associado a adware/malware conhecido (\(m))") }
        if let m = Heuristics.match(haystack, Heuristics.spyware) { raise(.high, "software de monitoramento/espionagem (\(m))") }
        if let m = Heuristics.match(haystack, Heuristics.remoteAccess) { raise(.medium, "software de acesso remoto (\(m))") }
        if item.keepAlive && sev >= .medium { reasons.append("reinicia sozinho se for encerrado") }
        return (sev, reasons)
    }

    static func launchItems() -> [Finding] {
        let dirs: [(String, LaunchDomain, String)] = [
            (FS.home + "/Library/LaunchAgents", .userAgent, "agente do usuário"),
            ("/Library/LaunchAgents", .globalAgent, "agente de todos os usuários"),
            ("/Library/LaunchDaemons", .daemon, "serviço do sistema (root)"),
        ]
        var out: [Finding] = []
        for (dir, domain, kind) in dirs {
            for name in FS.list(dir) where name.hasSuffix(".plist") {
                let p = dir + "/" + name
                guard let item = LaunchItem(path: p) else {
                    out.append(Finding(group: gLaunch, title: name, detail: "Não foi possível ler o arquivo (\(kind))",
                                       path: p, severity: .low, action: .disableLaunchItem(label: name, domain: domain)))
                    continue
                }
                let (sev, reasons) = evaluate(item, domain: domain)
                let prog = item.executable.map { "Executa: \(FS.tilde($0))" } ?? "Sem programa definido"
                out.append(Finding(group: gLaunch, title: item.label,
                                   detail: ([kind.capitalized, prog] + reasons).joined(separator: " • "),
                                   path: p, severity: sev, action: .disableLaunchItem(label: item.label, domain: domain)))
            }
        }
        return out
    }

    // MARK: - Spyware & remote access

    static func spyAndRemote() -> [Finding] {
        var out: [Finding] = []
        let apps = Installed.appBundles(in: ["/Applications", FS.home + "/Applications", "/Library/Application Support"], depth: 2)
        var seen = Set<String>()
        for app in apps {
            let info = Installed.info(app)
            let hay = info.name + " " + (info.bundleID ?? "")
            if let m = Heuristics.match(hay, Heuristics.spyware), seen.insert(app).inserted {
                out.append(Finding(group: gSpy, title: info.name,
                                   detail: "Software de monitoramento/espionagem (\(m)). Pode registrar teclas, telas e atividades. Se não foi você (ou sua empresa) que instalou, remova.",
                                   path: app, size: FS.size(app), severity: .high, action: .uninstallApp,
                                   extraPaths: Installed.relatedFiles(bundleID: info.bundleID, name: info.name, appPath: info.path)))
            } else if let m = Heuristics.match(hay, Heuristics.remoteAccess), seen.insert(app).inserted {
                out.append(Finding(group: gSpy, title: info.name,
                                   detail: "Software de acesso remoto (\(m)). Permite controlar este Mac à distância. Mantenha só se você usa e reconhece.",
                                   path: app, size: FS.size(app), severity: .medium, action: .uninstallApp,
                                   extraPaths: Installed.relatedFiles(bundleID: info.bundleID, name: info.name, appPath: info.path)))
            } else if let m = Heuristics.match(hay, Heuristics.malware), seen.insert(app).inserted {
                out.append(Finding(group: gSpy, title: info.name,
                                   detail: "Nome associado a adware/malware conhecido (\(m)).",
                                   path: app, size: FS.size(app), severity: .high, action: .uninstallApp,
                                   extraPaths: Installed.relatedFiles(bundleID: info.bundleID, name: info.name, appPath: info.path)))
            }
        }
        return out
    }

    // MARK: - TCC privacy permissions

    static let tccServices: [String: (String, Severity, String)] = [
        "kTCCServiceListenEvent": ("Monitoramento de entrada (lê o teclado)", .medium, "Privacy_ListenEvent"),
        "kTCCServiceAccessibility": ("Acessibilidade (controla o computador)", .medium, "Privacy_Accessibility"),
        "kTCCServicePostEvent": ("Envio de eventos (simula teclado/mouse)", .medium, "Privacy_Accessibility"),
        "kTCCServiceScreenCapture": ("Gravação de tela", .medium, "Privacy_ScreenCapture"),
        "kTCCServiceSystemPolicyAllFiles": ("Acesso total ao disco", .medium, "Privacy_AllFiles"),
        "kTCCServiceMicrophone": ("Microfone", .low, "Privacy_Microphone"),
        "kTCCServiceCamera": ("Câmera", .low, "Privacy_Camera"),
        "kTCCServiceAddressBook": ("Contatos", .info, "Privacy_Contacts"),
        "kTCCServiceCalendar": ("Calendários", .info, "Privacy_Calendars"),
        "kTCCServicePhotos": ("Fotos", .info, "Privacy_Photos"),
        "kTCCServiceSystemPolicyDesktopFolder": ("Pasta Mesa", .info, "Privacy_FilesAndFolders"),
        "kTCCServiceSystemPolicyDocumentsFolder": ("Pasta Documentos", .info, "Privacy_FilesAndFolders"),
        "kTCCServiceSystemPolicyDownloadsFolder": ("Pasta Downloads", .info, "Privacy_FilesAndFolders"),
        "kTCCServiceAppleEvents": ("Automação (controla outros apps)", .info, "Privacy_Automation"),
        "kTCCServiceEndpointSecurityClient": ("Monitoramento de segurança do sistema", .low, "Privacy_AllFiles"),
    ]

    static func privacy() -> [Finding] {
        let dbs = [FS.home + "/Library/Application Support/com.apple.TCC/TCC.db",
                   "/Library/Application Support/com.apple.TCC/TCC.db"]
        var out: [Finding] = []
        var anyRead = false
        var seen = Set<String>()
        for db in dbs {
            let res = Shell.run("/usr/bin/sqlite3", ["-readonly", "-separator", "|", db,
                                                    "SELECT service, client, client_type, indirect_object_identifier FROM access WHERE auth_value >= 2;"], timeout: 10)
            guard res.status == 0 else { continue }
            anyRead = true
            for line in res.out.split(separator: "\n") {
                let f = line.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
                guard f.count >= 3, let svc = tccServices[f[0]] else { continue }
                let client = f[1]
                guard seen.insert(f[0] + client + (f.count > 3 ? f[3] : "")).inserted else { continue }
                let isPath = f[2] == "1"
                let apple = client.hasPrefix("com.apple.") || client.hasPrefix("apple.") || CodeSign.isSystemPath(client)
                var sev = apple ? .ok : svc.1
                var detail = "Permissão: \(svc.0)"
                if !isPath && !apple {
                    if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: client) {
                        let s = CodeSign.check(url.path)
                        detail += " • \(url.deletingPathExtension().lastPathComponent) • \(s.text)"
                        if s.kind == .signed && sev == .medium { sev = .low }
                        if s.kind == .unsigned || s.kind == .invalid { sev = max(sev, .high) }
                    } else {
                        detail += " • app não encontrado (permissão órfã de app removido)"
                        sev = .info
                    }
                }
                if let m = Heuristics.match(client, Heuristics.spyware) {
                    sev = .high; detail += " • SOFTWARE DE MONITORAMENTO (\(m))"
                } else if let m = Heuristics.match(client, Heuristics.remoteAccess), svc.1 >= .medium {
                    sev = max(sev, .medium); detail += " • software de acesso remoto (\(m)) com esta permissão pode ver/controlar seu Mac à distância"
                }
                if f[0] == "kTCCServiceAppleEvents", f.count > 3, !f[3].isEmpty, f[3] != "UNUSED" { detail += " → \(f[3])" }
                var path: String? = nil
                if isPath {
                    path = client
                    if !FS.exists(client) { sev = .info; detail += " • programa não existe mais (permissão órfã)" }
                    else if !apple {
                        let s = CodeSign.check(client)
                        detail += " • \(s.text)"
                        if s.kind == .unsigned || s.kind == .invalid { sev = max(sev, .high) }
                    }
                }
                let name = isPath ? (client as NSString).lastPathComponent : client
                out.append(Finding(group: gPrivacy, title: "\(name) — \(svc.0)", detail: detail, path: path, severity: sev,
                                   action: .openURL("x-apple.systempreferences:com.apple.preference.security?\(svc.2)")))
            }
        }
        if !anyRead {
            out.append(Finding(group: gPrivacy, title: "Sem acesso às permissões de privacidade",
                               detail: "Para ver quais apps podem gravar a tela, ler o teclado, usar câmera e microfone, conceda “Acesso Total ao Disco” ao Capivara e analise de novo.",
                               severity: .low, action: .openURL(fdaURL)))
        }
        return out.sorted { $0.severity > $1.severity }
    }

    // MARK: - Browser extensions

    static func browserExtensions() -> [Finding] {
        let base = FS.home + "/Library/Application Support"
        let chromium: [(String, String)] = [
            ("Chrome", "Google/Chrome"), ("Edge", "Microsoft Edge"), ("Brave", "BraveSoftware/Brave-Browser"),
            ("Vivaldi", "Vivaldi"), ("Arc", "Arc/User Data"), ("Chromium", "Chromium"), ("Opera", "com.operasoftware.Opera"),
        ]
        let riskyPerms: Set<String> = ["webRequest", "webRequestBlocking", "cookies", "history", "tabs", "clipboardRead",
                                       "nativeMessaging", "debugger", "proxy", "management", "downloads", "privacy"]
        let broadHosts: Set<String> = ["<all_urls>", "*://*/*", "http://*/*", "https://*/*"]
        var out: [Finding] = []

        for (browser, rel) in chromium {
            let root = base + "/" + rel
            guard FS.isDirectory(root) else { continue }
            let profiles = ["Default"] + FS.list(root).filter { $0.hasPrefix("Profile ") } + (FS.isDirectory(root + "/Extensions") ? [""] : [])
            for profile in profiles {
                let extDir = profile.isEmpty ? root + "/Extensions" : root + "/" + profile + "/Extensions"
                for extID in FS.list(extDir) where extID.count == 32 {
                    guard let ver = FS.list(extDir + "/" + extID).last else { continue }
                    let dir = extDir + "/" + extID + "/" + ver
                    guard let data = FS.fm.contents(atPath: dir + "/manifest.json"),
                          let m = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
                    let name = resolveName(m["name"] as? String ?? extID, dir: dir, defaultLocale: m["default_locale"] as? String)
                    var perms = Set((m["permissions"] as? [Any] ?? []).compactMap { $0 as? String })
                    perms.formUnion((m["host_permissions"] as? [String]) ?? [])
                    perms.formUnion((m["optional_permissions"] as? [Any] ?? []).compactMap { $0 as? String })
                    for cs in (m["content_scripts"] as? [[String: Any]]) ?? [] { perms.formUnion((cs["matches"] as? [String]) ?? []) }
                    let broad = !perms.isDisjoint(with: broadHosts)
                    let risky = perms.intersection(riskyPerms).sorted()
                    var sev: Severity = .info
                    var detail = "\(browser)\(profile.isEmpty ? "" : " (\(profile))") • versão \(ver)"
                    if broad {
                        let dataAccess: Set<String> = ["cookies", "webRequest", "webRequestBlocking", "debugger", "proxy", "history", "clipboardRead"]
                        sev = perms.isDisjoint(with: dataAccess) ? .low : .medium
                        detail += " • pode ler e alterar dados em TODOS os sites"
                    }
                    if !risky.isEmpty { detail += " • permissões: " + risky.joined(separator: ", ") }
                    if let m = Heuristics.match(name, Heuristics.malware + Heuristics.spyware) { sev = .high; detail += " • nome suspeito (\(m))" }
                    out.append(Finding(group: gBrowser, title: name, detail: detail, path: dir, severity: sev))
                }
            }
        }

        // Firefox
        let ff = base + "/Firefox/Profiles"
        for profile in FS.list(ff) {
            guard let data = FS.fm.contents(atPath: ff + "/" + profile + "/extensions.json"),
                  let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let addons = j["addons"] as? [[String: Any]] else { continue }
            for a in addons where (a["type"] as? String) == "extension" && (a["location"] as? String) == "app-profile" {
                let name = ((a["defaultLocale"] as? [String: Any])?["name"] as? String) ?? (a["id"] as? String ?? "?")
                let perms = ((a["userPermissions"] as? [String: Any])?["origins"] as? [String]) ?? []
                let broad = !Set(perms).isDisjoint(with: broadHosts)
                out.append(Finding(group: gBrowser, title: name,
                                   detail: "Firefox (\(profile))" + (broad ? " • pode ler e alterar dados em TODOS os sites" : ""),
                                   path: a["path"] as? String, severity: broad ? .low : .info))
            }
        }

        // Safari web extensions (via PlugInKit)
        let pk = Shell.out("/usr/bin/pluginkit", ["-mA", "-p", "com.apple.Safari.web-extension"], timeout: 10)
        for line in pk.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            guard !t.isEmpty else { continue }
            let id = t.components(separatedBy: "(").first?.trimmingCharacters(in: CharacterSet(charactersIn: "+-!= ")) ?? t
            out.append(Finding(group: gBrowser, title: id, detail: "Extensão do Safari", severity: .info))
        }
        return out.sorted { $0.severity > $1.severity }
    }

    static func resolveName(_ raw: String, dir: String, defaultLocale: String?) -> String {
        guard raw.hasPrefix("__MSG_"), raw.hasSuffix("__") else { return raw }
        let key = String(raw.dropFirst(6).dropLast(2)).lowercased()
        for loc in [defaultLocale ?? "en", "en", "en_US", "pt_BR"] {
            guard let data = FS.fm.contents(atPath: "\(dir)/_locales/\(loc)/messages.json"),
                  let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
            for (k, v) in j where k.lowercased() == key {
                if let msg = (v as? [String: Any])?["message"] as? String { return msg }
            }
        }
        return raw
    }

    // MARK: - Network

    static func network() -> [Finding] {
        var out: [Finding] = []
        // Proxy
        var proxy: [String: String] = [:]
        for line in Shell.out("/usr/sbin/scutil", ["--proxy"]).split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if parts.count == 2 { proxy[parts[0]] = parts[1] }
        }
        var proxies: [String] = []
        for kind in ["HTTP", "HTTPS", "SOCKS"] where proxy["\(kind)Enable"] == "1" {
            proxies.append("\(kind) → \(proxy["\(kind)Proxy"] ?? "?"):\(proxy["\(kind)Port"] ?? "?")")
        }
        if proxy["ProxyAutoConfigEnable"] == "1" { proxies.append("PAC → \(proxy["ProxyAutoConfigURLString"] ?? "?")") }
        out.append(Finding(group: gNetwork, title: "Proxy de internet",
                           detail: proxies.isEmpty ? "Nenhum proxy configurado — conexão direta"
                                                   : "Seu tráfego passa por: \(proxies.joined(separator: "; ")). Se você não configurou isso, pode ser interceptação.",
                           severity: proxies.isEmpty ? .ok : .medium,
                           action: proxies.isEmpty ? .none : .openURL("x-apple.systempreferences:com.apple.Network-Settings.extension")))

        // DNS
        var dns: [String] = []
        for line in Shell.out("/usr/sbin/scutil", ["--dns"]).split(separator: "\n") where line.contains("nameserver[") {
            if let ip = line.split(separator: ":", maxSplits: 1).last?.trimmingCharacters(in: .whitespaces), !dns.contains(ip) { dns.append(ip) }
        }
        if !dns.isEmpty {
            out.append(Finding(group: gNetwork, title: "Servidores DNS em uso", detail: dns.prefix(8).joined(separator: ", ") + " — confira se são os do seu provedor/roteador ou de um serviço que você escolheu.", severity: .info))
        }

        // /etc/hosts
        let defaults = ["localhost", "broadcasthost"]
        let hostsLines = ((try? String(contentsOfFile: "/etc/hosts", encoding: .utf8)) ?? "")
            .split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
            .filter { l in !defaults.contains(where: { l.hasSuffix($0) }) }
        if !hostsLines.isEmpty {
            let redirects = hostsLines.filter { !($0.hasPrefix("0.0.0.0") || $0.hasPrefix("127.0.0.1") || $0.hasPrefix("::")) }
            out.append(Finding(group: gNetwork, title: "Entradas personalizadas em /etc/hosts",
                               detail: "\(hostsLines.count) entradas (\(redirects.count) redirecionam para outro IP). Ex.: " + hostsLines.prefix(4).joined(separator: " | "),
                               path: "/etc/hosts", severity: redirects.isEmpty ? .info : .medium))
        }

        // Listening sharing services (system-wide via netstat)
        let ports: [String: String] = ["22": "Login remoto (SSH)", "5900": "Compartilhamento de Tela (VNC)",
                                       "3283": "Apple Remote Desktop", "445": "Compartilhamento de arquivos (SMB)",
                                       "548": "Compartilhamento de arquivos (AFP)", "3389": "Área de trabalho remota (RDP)"]
        var found = Set<String>()
        for line in Shell.out("/usr/sbin/netstat", ["-anv", "-p", "tcp"], timeout: 10).split(separator: "\n") where line.contains("LISTEN") {
            let cols = line.split(separator: " ", omittingEmptySubsequences: true)
            guard cols.count > 3 else { continue }
            let local = String(cols[3])
            guard !local.hasPrefix("127.") && !local.hasPrefix("::1") else { continue }
            if let port = local.split(separator: ".").last.map(String.init), let name = ports[port] { found.insert(name) }
        }
        for name in found.sorted() {
            out.append(Finding(group: gNetwork, title: name,
                               detail: "Este Mac aceita conexões externas por este serviço. Se você não ativou, desative em Ajustes > Geral > Compartilhamento.",
                               severity: .medium, action: .openURL("x-apple.systempreferences:com.apple.Sharing-Settings.extension")))
        }
        return out
    }

    // MARK: - Certificates & configuration profiles

    static func certsAndProfiles() -> [Finding] {
        var out: [Finding] = []
        for (args, scope) in [(["dump-trust-settings"], "usuário"), (["dump-trust-settings", "-d"], "administrador")] {
            let r = Shell.run("/usr/bin/security", args, timeout: 15)
            for line in r.out.split(separator: "\n") where line.hasPrefix("Cert ") {
                let name = line.split(separator: ":", maxSplits: 1).last?.trimmingCharacters(in: .whitespaces) ?? String(line)
                out.append(Finding(group: gCerts, title: "Certificado confiado manualmente: \(name)",
                                   detail: "Confiança personalizada (\(scope)). Certificados raiz instalados por terceiros permitem interceptar conexões HTTPS. Mantenha só se reconhece (VPN corporativa, ferramenta de desenvolvimento).",
                                   severity: .medium, action: .openURL("file:///System/Applications/Utilities/Keychain%20Access.app")))
            }
        }
        let profiles = Shell.run("/usr/bin/profiles", ["list"], timeout: 15).out
        for line in profiles.split(separator: "\n") where line.contains("profileIdentifier:") {
            let id = line.components(separatedBy: "profileIdentifier:").last?.trimmingCharacters(in: .whitespaces) ?? "?"
            out.append(Finding(group: gCerts, title: "Perfil de configuração: \(id)",
                               detail: "Perfis podem instalar certificados, proxies, VPNs e restrições. Remova em Ajustes > Geral > Gerenciamento de Dispositivos se não reconhecer.",
                               severity: .medium, action: .openURL("x-apple.systempreferences:com.apple.Profiles-Settings.extension")))
        }
        let enroll = Shell.run("/usr/bin/profiles", ["status", "-type", "enrollment"], timeout: 15).out
        if enroll.contains("MDM enrollment: Yes") {
            out.append(Finding(group: gCerts, title: "Mac gerenciado por MDM",
                               detail: "Uma organização administra este Mac remotamente (pode instalar apps, aplicar políticas e coletar dados). Normal em Macs corporativos.",
                               severity: .low))
        }
        return out
    }

    // MARK: - System & kernel extensions

    static func extensions() -> [Finding] {
        var out: [Finding] = []
        var category = ""
        for line in Shell.out("/usr/bin/systemextensionsctl", ["list"], timeout: 10).split(separator: "\n") {
            if line.hasPrefix("---") { category = String(line); continue }
            guard line.contains("[activated enabled]") else { continue }
            let cols = line.split(separator: "\t").map { $0.trimmingCharacters(in: .whitespaces) }
            guard cols.count >= 5 else { continue }
            let name = cols[4], id = cols[3], team = cols[2]
            var sev: Severity = .info
            var detail = "\(id) • equipe \(team)"
            if category.contains("network_extension") { sev = .low; detail += " • extensão de rede: pode filtrar ou inspecionar seu tráfego" }
            else if category.contains("endpoint_security") { detail += " • segurança (antivírus/EDR): monitora a atividade do sistema" }
            else if category.contains("driver") { detail += " • driver" }
            if let m = Heuristics.match(name + id, Heuristics.spyware + Heuristics.malware) { sev = .high; detail += " • nome suspeito (\(m))" }
            out.append(Finding(group: gExt, title: name, detail: detail, severity: sev))
        }
        for line in Shell.out("/usr/bin/kmutil", ["showloaded", "--list-only"], timeout: 20).split(separator: "\n") {
            let cols = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard let vi = cols.firstIndex(where: { $0.hasPrefix("(") }), vi > 0 else { continue }
            let id = cols[vi - 1]
            guard id.contains("."), !id.hasPrefix("com.apple.") else { continue }
            out.append(Finding(group: gExt, title: id,
                               detail: "Extensão de kernel de terceiros carregada — roda com acesso total ao sistema.",
                               severity: .low))
        }
        return out
    }

    // MARK: - Hidden executables

    static func hiddenExecutables(_ r: Reporter) -> [Finding] {
        var out: [Finding] = []
        var files: [String] = []
        func walk(_ dir: String, depth: Int, onlyHiddenAtTop: Bool) {
            for name in FS.list(dir) {
                if onlyHiddenAtTop && !name.hasPrefix(".") { continue }
                let p = dir + "/" + name
                if FS.isDirectory(p) {
                    if depth > 0 && !p.hasSuffix(".app") { walk(p, depth: depth - 1, onlyHiddenAtTop: false) }
                } else if files.count < 4000 {
                    files.append(p)
                }
            }
        }
        walk("/tmp", depth: 3, onlyHiddenAtTop: false)
        walk("/private/var/tmp", depth: 3, onlyHiddenAtTop: false)
        walk("/Users/Shared", depth: 3, onlyHiddenAtTop: false)
        walk(FS.home + "/Library/Application Support", depth: 3, onlyHiddenAtTop: true)
        walk("/Library/Application Support", depth: 3, onlyHiddenAtTop: true)
        // top-level files in the home folder
        for name in FS.list(FS.home) where !FS.isDirectory(FS.home + "/" + name) { files.append(FS.home + "/" + name) }

        for p in files {
            guard FS.isMachO(p) else { continue }
            r.report("Verificando \(FS.tilde(p))…")
            let s = CodeSign.check(p)
            let sev: Severity = (s.kind == .unsigned || s.kind == .invalid) ? .high : (s.kind == .adhoc ? .medium : .low)
            out.append(Finding(group: gHidden, title: (p as NSString).lastPathComponent,
                               detail: "Programa em local incomum (\(FS.tilde((p as NSString).deletingLastPathComponent))) • \(s.text)",
                               path: p, size: FS.size(p), severity: sev, action: .trash))
        }
        return out
    }

    // MARK: - App signatures

    static func appSignatures(_ r: Reporter) -> [Finding] {
        var out: [Finding] = []
        for app in Installed.appBundles(in: ["/Applications", FS.home + "/Applications"], depth: 1) {
            if Installed.isWrappedIOSApp(app) { continue } // iOS apps: protected by FairPlay, not codesign-checkable
            let info = Installed.info(app)
            r.report("Assinatura: \(info.name)")
            let s = CodeSign.check(app)
            let sev: Severity
            switch s.kind {
            case .invalid: sev = .high
            case .unsigned: sev = .medium
            case .adhoc: sev = .low
            default: continue
            }
            out.append(Finding(group: gApps, title: info.name,
                               detail: s.text + (s.kind == .invalid ? " — o app pode ter sido adulterado ou estar corrompido. Reinstale do site oficial." : " — não passou pela verificação da Apple. Confira a origem."),
                               path: app, size: FS.size(app), severity: sev, action: .uninstallApp,
                               extraPaths: Installed.relatedFiles(bundleID: info.bundleID, name: info.name, appPath: info.path)))
        }
        return out
    }
}
