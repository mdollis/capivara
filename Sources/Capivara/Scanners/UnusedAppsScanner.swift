import Foundation
import AppKit
import CoreServices

enum UnusedAppsScanner {
    static func scan(days: Int, _ r: Reporter) -> [Finding] {
        let cutoff = Date().addingTimeInterval(-Double(days) * 86_400)
        let running = Set(NSWorkspace.shared.runningApplications.compactMap { $0.bundleURL?.standardizedFileURL.path })
        let apps = Installed.appBundles(in: ["/Applications", FS.home + "/Applications"], depth: 1)
        var out: [Finding] = []

        for app in apps {
            let info = Installed.info(app)
            if info.bundleID?.hasPrefix("com.apple.") == true { continue }
            if running.contains(URL(fileURLWithPath: app).standardizedFileURL.path) { continue }
            r.report("Verificando \(info.name)…")

            var lastUsed: Date?
            var added: Date?
            if let item = MDItemCreate(kCFAllocatorDefault, app as CFString) {
                lastUsed = MDItemCopyAttribute(item, kMDItemLastUsedDate) as? Date
                added = MDItemCopyAttribute(item, kMDItemDateAdded) as? Date
            }
            if let lastUsed, lastUsed > cutoff { continue }
            if lastUsed == nil {
                let installed = added ?? FS.created(app) ?? Date()
                if installed > cutoff { continue } // installed recently, give it a chance
            }

            let size = FS.size(app)
            let related = Installed.relatedFiles(bundleID: info.bundleID, name: info.name, appPath: info.path)
            let relSize = related.reduce(Int64(0)) { $0 + FS.size($1) }
            let mas = FS.exists(app + "/Contents/_MASReceipt") ? " • App Store" : ""

            var detail: String
            if let lastUsed {
                detail = "Último uso há \(FS.daysAgo(lastUsed)) dias (\(FS.date(lastUsed)))"
            } else {
                detail = "Sem registro de uso no Spotlight • instalado em \(FS.date(added ?? FS.created(app)))"
            }
            detail += " • versão \(info.version ?? "?")\(mas)"
            if !related.isEmpty { detail += " • \(related.count) arquivos de suporte (\(FS.fmt(relSize)))" }

            out.append(Finding(group: lastUsed == nil ? "Nunca abertos (segundo o Spotlight)" : "Sem uso há mais de \(days) dias",
                               title: info.name, detail: detail, path: app, size: size + relSize,
                               severity: .low, action: .uninstallApp, extraPaths: related))
        }
        return out.sorted { $0.size > $1.size }
    }
}
