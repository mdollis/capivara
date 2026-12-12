import Foundation

enum JunkScanner {
    static func scan(_ r: Reporter) -> [Finding] {
        let h = FS.home
        var out: [Finding] = []

        // Application caches
        r.report("Analisando caches…", force: true)
        for name in FS.list("\(h)/Library/Caches") {
            let p = "\(h)/Library/Caches/\(name)"
            r.report("Caches: \(name)")
            let s = FS.size(p)
            guard s >= 1_000_000 else { continue }
            let apple = name.hasPrefix("com.apple.")
            out.append(Finding(group: "Caches de aplicativos", title: name,
                               detail: apple ? "Cache do sistema — o macOS recria quando precisar"
                                             : "Cache — o app recria automaticamente quando precisar",
                               path: p, size: s, severity: .info, action: .trash, preselected: !apple))
        }

        // Logs & crash reports
        r.report("Analisando logs…", force: true)
        for name in FS.list("\(h)/Library/Logs") {
            let p = "\(h)/Library/Logs/\(name)"
            let s = FS.size(p)
            guard s >= 200_000 else { continue }
            out.append(Finding(group: "Logs e relatórios de falhas", title: name,
                               detail: "Registros antigos de apps — seguros de apagar",
                               path: p, size: s, severity: .info, action: .trash, preselected: true))
        }

        // Developer leftovers
        r.report("Analisando arquivos de desenvolvimento…", force: true)
        let dev: [(String, String, Bool)] = [
            ("\(h)/Library/Developer/Xcode/DerivedData", "Xcode — DerivedData (builds intermediários)", true),
            ("\(h)/Library/Developer/Xcode/iOS DeviceSupport", "Xcode — símbolos de dispositivos iOS", false),
            ("\(h)/Library/Developer/Xcode/watchOS DeviceSupport", "Xcode — símbolos de dispositivos watchOS", false),
            ("\(h)/Library/Developer/Xcode/Archives", "Xcode — Archives (builds publicados)", false),
            ("\(h)/Library/Developer/CoreSimulator/Caches", "Simulador iOS — caches", true),
            ("\(h)/.npm/_cacache", "npm — cache de pacotes", true),
            ("\(h)/.gradle/caches", "Gradle — cache", true),
            ("\(h)/.cargo/registry/cache", "Cargo (Rust) — cache de crates", true),
            ("\(h)/go/pkg/mod/cache", "Go — cache de módulos", true),
            ("\(h)/.pnpm-store", "pnpm — store global", false),
            ("\(h)/.m2/repository", "Maven — repositório local", false),
        ]
        for (p, title, pre) in dev where FS.exists(p) {
            r.report("Medindo \(title)…")
            let s = FS.size(p)
            guard s >= 5_000_000 else { continue }
            out.append(Finding(group: "Arquivos de desenvolvimento", title: title,
                               detail: pre ? "Recriado automaticamente no próximo build/instalação"
                                           : "Pode ser baixado/gerado de novo, mas confira antes",
                               path: p, size: s, severity: .info, action: .trash, preselected: pre))
        }
        for name in FS.list("\(h)/.cache") {
            let p = "\(h)/.cache/\(name)"
            let s = FS.size(p)
            guard s >= 5_000_000 else { continue }
            out.append(Finding(group: "Arquivos de desenvolvimento", title: "~/.cache/\(name)",
                               detail: "Cache de ferramenta de linha de comando (modelos/pacotes baixados)",
                               path: p, size: s, severity: .info, action: .trash, preselected: false))
        }

        // Installers left in Downloads
        r.report("Procurando instaladores esquecidos…", force: true)
        let dl = "\(h)/Downloads"
        let exts: Set<String> = ["dmg", "pkg", "mpkg", "iso", "xip"]
        for name in FS.list(dl) where exts.contains((name as NSString).pathExtension.lowercased()) {
            let p = "\(dl)/\(name)"
            let age = FS.modified(p).map(FS.daysAgo) ?? 0
            out.append(Finding(group: "Instaladores baixados", title: name,
                               detail: "Instalador baixado há \(age) dias — o app já foi instalado?",
                               path: p, size: FS.size(p), severity: .info, action: .trash, preselected: age > 7))
        }

        // iOS backups & firmware
        r.report("Procurando backups e atualizações de iPhone/iPad…", force: true)
        let backups = "\(h)/Library/Application Support/MobileSync/Backup"
        for name in FS.list(backups) {
            let p = "\(backups)/\(name)"
            let info = FS.plist(p + "/Info.plist")
            let device = (info?["Device Name"] as? String) ?? name
            out.append(Finding(group: "Backups e atualizações de iPhone/iPad", title: "Backup: \(device)",
                               detail: "Última alteração: \(FS.date(FS.modified(p))) — apague só se tiver outro backup",
                               path: p, size: FS.size(p), severity: .info, action: .trash, preselected: false))
        }
        for dir in ["\(h)/Library/iTunes/iPhone Software Updates", "\(h)/Library/iTunes/iPad Software Updates"] {
            for name in FS.list(dir) {
                let p = "\(dir)/\(name)"
                out.append(Finding(group: "Backups e atualizações de iPhone/iPad", title: name,
                                   detail: "Firmware de iOS baixado — pode ser baixado de novo",
                                   path: p, size: FS.size(p), severity: .info, action: .trash, preselected: true))
            }
        }

        // Trash
        r.report("Verificando a Lixeira…", force: true)
        let t = "\(h)/.Trash"
        if let items = FS.tryList(t) {
            if !items.isEmpty {
                let s = items.reduce(Int64(0)) { $0 + FS.size(t + "/" + $1) }
                out.append(Finding(group: "Lixeira", title: "Esvaziar a Lixeira",
                                   detail: "\(items.count) itens — remoção definitiva",
                                   path: t, size: s, severity: .info, action: .emptyTrash))
            }
        } else {
            out.append(Finding(group: "Lixeira", title: "Esvaziar a Lixeira",
                               detail: "Sem permissão para medir (conceda Acesso Total ao Disco). Pode ser esvaziada via Finder.",
                               path: t, severity: .info, action: .emptyTrash))
        }

        return out
    }
}
