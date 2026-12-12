import Foundation
import SwiftUI

@MainActor
final class ScanModel: ObservableObject, Identifiable {
    let kind: ModuleKind
    nonisolated var id: String { kind.rawValue }

    @Published var findings: [Finding] = []
    @Published var selection = Set<UUID>()
    @Published var isScanning = false
    @Published var status = ""
    @Published var lastScan: Date?
    @Published var options = ScanOptions()
    @Published var failures: [ActionFailure] = []
    @Published var report: ActionReport?
    @Published var isPerforming = false

    init(kind: ModuleKind) { self.kind = kind }

    var totalSize: Int64 { findings.filter { $0.action.isSelectable }.reduce(0) { $0 + $1.size } }
    var selectedFindings: [Finding] { findings.filter { selection.contains($0.id) } }
    var selectedSize: Int64 { selectedFindings.reduce(0) { $0 + $1.size } }
    var alertCount: Int { findings.filter { $0.severity >= .low }.count }
    var highCount: Int { findings.filter { $0.severity == .high }.count }

    func scan() async {
        guard !isScanning else { return }
        isScanning = true
        findings = []
        selection = []
        status = "Iniciando…"
        let kind = self.kind
        let opts = options
        let reporter = Reporter { [weak self] msg in
            Task { @MainActor in self?.status = msg }
        }
        let result = await Task.detached(priority: .userInitiated) { () -> [Finding] in
            switch kind {
            case .junk: return JunkScanner.scan(reporter)
            case .leftovers: return LeftoverScanner.scan(reporter)
            case .unusedApps: return UnusedAppsScanner.scan(days: opts.unusedDays, reporter)
            case .duplicates: return DuplicateScanner.scan(folders: opts.duplicateFolders, minSize: opts.duplicateMinSize, reporter)
            case .security: return SecurityScanner.scan(reporter)
            case .processes: return ProcessScanner.scan(reporter)
            }
        }.value
        findings = result
        selection = Set(result.filter { $0.preselected && $0.action.isSelectable }.map(\.id))
        lastScan = Date()
        isScanning = false
        status = ""
    }

    /// Itens que serão processados. Em duplicados, nunca remove todas as cópias de um grupo:
    /// se todas estiverem marcadas, a sugerida para manter (a primeira) fica de fora.
    var actionableSelection: [Finding] {
        var items = selectedFindings
        if kind == .duplicates {
            var byGroup: [String: [Finding]] = [:]
            for f in findings { byGroup[f.group, default: []].append(f) }
            for (_, all) in byGroup where all.allSatisfy({ selection.contains($0.id) }) {
                if let keep = all.first { items.removeAll { $0.id == keep.id } }
            }
        }
        return items
    }

    func performSelected() async {
        guard !isPerforming else { return }
        let items = actionableSelection
        guard !items.isEmpty else { return }
        isPerforming = true
        let r = await Task.detached(priority: .userInitiated) { Actions.perform(items) }.value
        apply(r)
        report = ActionReport(title: kind.actionLabel, succeeded: r.succeeded.count, failures: r.failures)
        isPerforming = false
    }

    func retryAsAdmin() {
        let items = failures.filter(\.needsAdmin).map(\.finding)
        guard !items.isEmpty else { return }
        let r = Actions.performAsAdmin(items)
        apply(r)
        report = ActionReport(title: "Como administrador", succeeded: r.succeeded.count, failures: r.failures)
    }

    private func apply(_ r: ActionResult) {
        // Processes may appear in several groups: remove every row for a killed PID.
        let killedPIDs = Set(findings.filter { r.succeeded.contains($0.id) && $0.action == .killProcess }.compactMap(\.pid))
        findings.removeAll { r.succeeded.contains($0.id) || ($0.pid.map(killedPIDs.contains) ?? false) }
        selection = selection.filter { id in findings.contains { $0.id == id } }
        failures = r.failures
    }
}

@MainActor
final class AppState: ObservableObject {
    let models: [ModuleKind: ScanModel]
    @Published var runningAll = false

    init() {
        var m: [ModuleKind: ScanModel] = [:]
        for k in ModuleKind.allCases { m[k] = ScanModel(kind: k) }
        models = m
    }

    func model(_ k: ModuleKind) -> ScanModel { models[k]! }

    func scanAll() async {
        runningAll = true
        for k in ModuleKind.allCases where k != .duplicates {
            await model(k).scan()
        }
        runningAll = false
    }

    var hasFullDiskAccess: Bool {
        FS.canRead(FS.home + "/Library/Application Support/com.apple.TCC/TCC.db")
    }
}
