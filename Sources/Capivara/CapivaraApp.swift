import SwiftUI
import AppKit

@main
struct CapivaraApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var state = AppState()

    init() {
        // Headless mode: Capivara --scan <junk|leftovers|unusedApps|duplicates|security|processes>
        let args = CommandLine.arguments
        if let i = args.firstIndex(of: "--scan") {
            let name = i + 1 < args.count ? args[i + 1] : ""
            guard let kind = ModuleKind(rawValue: name) else {
                print("Uso: Capivara --scan " + ModuleKind.allCases.map(\.rawValue).joined(separator: "|"))
                exit(2)
            }
            let r = Reporter { _ in }
            let opts = ScanOptions()
            let res: [Finding]
            switch kind {
            case .junk: res = JunkScanner.scan(r)
            case .leftovers: res = LeftoverScanner.scan(r)
            case .unusedApps: res = UnusedAppsScanner.scan(days: opts.unusedDays, r)
            case .duplicates: res = DuplicateScanner.scan(folders: opts.duplicateFolders, minSize: opts.duplicateMinSize, r)
            case .security: res = SecurityScanner.scan(r)
            case .processes: res = ProcessScanner.scan(r)
            }
            for f in res {
                let size = f.size > 0 ? FS.fmt(f.size) : "-"
                print("[\(f.severity.label)] \(f.group) | \(f.title) | \(size) | \(f.detail) | \(f.path.map(FS.tilde) ?? "")")
            }
            let total = res.filter { $0.action.isSelectable }.reduce(Int64(0)) { $0 + $1.size }
            print("— \(res.count) itens, \(FS.fmt(total)) em itens removíveis")
            exit(0)
        }
    }

    var body: some Scene {
        WindowGroup("Capivara") {
            ContentView()
                .environmentObject(state)
                .frame(minWidth: 1000, maxWidth: .infinity, minHeight: 660, maxHeight: .infinity)
        }
        .windowToolbarStyle(.unified)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("Sobre o Capivara") { Branding.showAbout() }
            }
        }

    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

enum NavItem: Hashable {
    case overview
    case module(ModuleKind)
}

struct ContentView: View {
    @EnvironmentObject var state: AppState
    @State private var nav: NavItem? = .overview
    @State private var columns: NavigationSplitViewVisibility = .all

    var body: some View {
        NavigationSplitView(columnVisibility: $columns) {
            List(selection: $nav) {
                Label("Visão geral", systemImage: "gauge.with.dots.needle.67percent").tag(NavItem.overview)
                Section("Limpeza") {
                    ForEach([ModuleKind.junk, .leftovers, .unusedApps, .duplicates]) { k in
                        SidebarRow(model: state.model(k)).tag(NavItem.module(k))
                    }
                }
                Section("Segurança") {
                    ForEach([ModuleKind.security, .processes]) { k in
                        SidebarRow(model: state.model(k)).tag(NavItem.module(k))
                    }
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                AvniCredit()
            }
            .navigationSplitViewColumnWidth(min: 220, ideal: 240)
        } detail: {
            Group {
                switch nav ?? .overview {
                case .overview:
                    OverviewView(nav: $nav)
                case .module(let k):
                    ModuleView(model: state.model(k)).id(k)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
    }
}

struct SidebarRow: View {
    @ObservedObject var model: ScanModel

    var body: some View {
        HStack {
            Label(model.kind.title, systemImage: model.kind.icon)
            Spacer()
            if model.isScanning {
                ProgressView().controlSize(.small)
            } else if model.lastScan != nil {
                if model.kind.isSecurity {
                    if model.alertCount > 0 {
                        Text("\(model.alertCount)").font(.caption.bold()).foregroundStyle(.white)
                            .padding(.horizontal, 6).padding(.vertical, 1)
                            .background(Capsule().fill(model.highCount > 0 ? Color.red : Color.orange))
                    } else {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                    }
                } else {
                    Text(FS.fmt(model.totalSize)).font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }
}
