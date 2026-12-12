import SwiftUI
import AppKit

struct ModuleView: View {
    @ObservedObject var model: ScanModel
    @State private var search = ""
    @State private var onlyAlerts = false
    @State private var confirming = false

    struct FindingGroup: Identifiable {
        var id: String { name }
        var name: String
        var items: [Finding]
    }

    var visible: [Finding] {
        model.findings.filter { f in
            (!onlyAlerts || f.severity >= .low) &&
            (search.isEmpty || f.title.localizedCaseInsensitiveContains(search)
                || f.detail.localizedCaseInsensitiveContains(search)
                || (f.path?.localizedCaseInsensitiveContains(search) ?? false))
        }
    }

    var groups: [FindingGroup] {
        var order: [String] = []
        var map: [String: [Finding]] = [:]
        for f in visible {
            if map[f.group] == nil { order.append(f.group) }
            map[f.group, default: []].append(f)
        }
        return order.map { name in
            var items = map[name]!
            if model.kind.showsSizes && model.kind != .duplicates { items.sort { $0.size > $1.size } }
            else if model.kind == .security { items.sort { $0.severity > $1.severity } }
            return FindingGroup(name: name, items: items)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            if model.kind == .duplicates { DuplicateOptions(model: model).padding([.horizontal, .bottom]) }
            if model.kind == .unusedApps { UnusedOptions(model: model).padding([.horizontal, .bottom]) }
            Divider()
            content
            Divider()
            footer
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .sheet(isPresented: $confirming) {
            ConfirmSheet(model: model)
        }
        .sheet(item: $model.report) { r in
            ResultSheet(model: model, report: r)
        }
    }

    var header: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: model.kind.icon).font(.system(size: 30)).foregroundStyle(.tint).frame(width: 40)
            VStack(alignment: .leading, spacing: 4) {
                Text(model.kind.title).font(.title2.bold()).lineLimit(1).fixedSize()
                Text(model.kind.summary).foregroundStyle(.secondary).lineLimit(2)
                if let d = model.lastScan, !model.isScanning {
                    Text("Última análise: \(d.formatted(date: .omitted, time: .shortened))").font(.caption).foregroundStyle(.tertiary)
                }
            }
            Spacer()
            TextField("Filtrar", text: $search)
                .textFieldStyle(.roundedBorder).frame(width: 130)
            if model.kind.isSecurity {
                Toggle("Só alertas", isOn: $onlyAlerts).toggleStyle(.switch).controlSize(.small)
            }
            Button {
                Task { await model.scan() }
            } label: {
                Label(model.isScanning ? "Puxando a capivara…" : "Puxar a capivara",
                      systemImage: "magnifyingglass")
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.isScanning)
        }
        .padding()
    }

    @ViewBuilder var content: some View {
        if model.isScanning {
            VStack(spacing: 12) {
                ProgressView()
                Text(model.status).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity).padding()
        } else if model.lastScan == nil {
            ContentUnavailableView("Clique em Puxar a capivara", systemImage: model.kind.icon,
                                   description: Text("Só olhamos: nada é alterado enquanto a capivara é puxada."))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if model.findings.isEmpty {
            ContentUnavailableView("Tudo limpo", systemImage: "checkmark.seal",
                                   description: Text("Nada encontrado nesta categoria."))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            List {
                ForEach(groups) { g in
                    Section {
                        ForEach(g.items) { f in
                            FindingRow(finding: f, model: model)
                        }
                    } header: {
                        GroupHeader(group: g, model: model)
                    }
                }
            }
            .listStyle(.inset(alternatesRowBackgrounds: true))
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    var footer: some View {
        HStack {
            let sel = model.selectedFindings
            if model.kind.showsSizes {
                Text("\(sel.count) selecionados • \(FS.fmt(model.selectedSize))").monospacedDigit()
            } else {
                Text("\(sel.count) selecionados")
            }
            Spacer()
            Button("Limpar seleção") { model.selection.removeAll() }.disabled(sel.isEmpty)
            Button(model.isPerforming ? "Processando…" : model.kind.actionLabel, role: .destructive) {
                // Age só sobre o que está visível: itens escondidos pelo filtro saem da seleção.
                let ids = Set(visible.map(\.id))
                model.selection = model.selection.intersection(ids)
                if !model.selection.isEmpty { confirming = true }
            }
                .buttonStyle(.borderedProminent).tint(model.kind.isSecurity ? .red : .accentColor)
                .disabled(sel.isEmpty || model.isScanning || model.isPerforming)
        }
        .padding(.horizontal).padding(.vertical, 10)
    }
}

struct GroupHeader: View {
    let group: ModuleView.FindingGroup
    @ObservedObject var model: ScanModel

    var body: some View {
        // Em duplicados, a caixa do grupo marca só as cópias (a primeira é a sugerida para manter).
        let selectable = group.items.filter { $0.action.isSelectable }
            .dropFirst(model.kind == .duplicates ? 1 : 0)
        let allOn = !selectable.isEmpty && selectable.allSatisfy { model.selection.contains($0.id) }
        HStack {
            if !selectable.isEmpty {
                Toggle("", isOn: Binding(get: { allOn }, set: { on in
                    for f in selectable { if on { model.selection.insert(f.id) } else { model.selection.remove(f.id) } }
                })).toggleStyle(.checkbox).labelsHidden()
            }
            Text(group.name).font(.headline)
            Text("(\(group.items.count))").foregroundStyle(.secondary)
            Spacer()
            if model.kind.showsSizes {
                Text(FS.fmt(group.items.reduce(0) { $0 + $1.size })).foregroundStyle(.secondary).monospacedDigit()
            }
        }
    }
}

struct FindingRow: View {
    let finding: Finding
    @ObservedObject var model: ScanModel

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            if finding.action.isSelectable {
                Toggle("", isOn: Binding(get: { model.selection.contains(finding.id) },
                                         set: { on in if on { model.selection.insert(finding.id) } else { model.selection.remove(finding.id) } }))
                    .toggleStyle(.checkbox).labelsHidden()
            } else {
                Spacer().frame(width: 14)
            }
            if model.kind.isSecurity || finding.severity >= .low {
                Image(systemName: finding.severity.symbol).foregroundStyle(finding.severity.color)
                    .help("Risco: \(finding.severity.label)")
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(finding.title).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                if !finding.detail.isEmpty {
                    Text(finding.detail).font(.caption).foregroundStyle(.secondary).lineLimit(4)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let p = finding.path {
                    Text(FS.tilde(p)).font(.caption2).foregroundStyle(.tertiary).lineLimit(1).truncationMode(.middle)
                        .textSelection(.enabled)
                }
            }
            Spacer(minLength: 8)
            if finding.size > 0 && (model.kind.showsSizes || model.kind == .processes) {
                Text(FS.fmt(finding.size)).monospacedDigit().foregroundStyle(.secondary)
            }
            if case let .openURL(u) = finding.action {
                Button("Abrir Ajustes") { openURL(u) }.controlSize(.small)
            }
            if let p = finding.path, FS.exists(p) {
                Button {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: p)])
                } label: { Image(systemName: "magnifyingglass.circle") }
                .buttonStyle(.borderless).help("Mostrar no Finder")
            }
        }
        .padding(.vertical, 2)
        .contextMenu {
            if let p = finding.path {
                Button("Mostrar no Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: p)]) }
                Button("Copiar caminho") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(p, forType: .string)
                }
            }
            Button("Pesquisar na web") {
                let q = finding.title.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ""
                openURL("https://duckduckgo.com/?q=\(q)+mac")
            }
        }
    }
}

struct ConfirmSheet: View {
    @ObservedObject var model: ScanModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let items = model.actionableSelection
        VStack(alignment: .leading, spacing: 12) {
            Text("Confirmar: \(model.kind.actionLabel.lowercased())").font(.title3.bold())
            Text(explanation).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            List(items) { f in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Text(f.title).bold().lineLimit(1)
                        Spacer()
                        if f.size > 0 { Text(FS.fmt(f.size)).monospacedDigit().foregroundStyle(.secondary) }
                    }
                    ForEach(Actions.describe(f), id: \.self) { d in
                        Text(d).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }
                }
                .padding(.vertical, 2)
            }
            .listStyle(.bordered(alternatesRowBackgrounds: true))
            HStack {
                Text("\(items.count) \(items.count == 1 ? "item" : "itens")"
                     + (model.kind.showsSizes ? " • \(FS.fmt(items.reduce(0) { $0 + $1.size }))" : "")).bold()
                Spacer()
                Button("Cancelar") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Confirmar", role: .destructive) {
                    dismiss()
                    Task { await model.performSelected() }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 620, height: 460)
    }

    var explanation: String {
        switch model.kind {
        case .processes:
            return "Os processos serão encerrados. Trabalho não salvo nesses apps pode ser perdido. Processos do sistema podem pedir senha de administrador."
        case .security:
            return "Itens de inicialização serão descarregados e movidos para a Lixeira (dá para restaurar). Itens do sistema pedem senha de administrador."
        default:
            return "Os itens irão para a Lixeira — você pode restaurá-los até esvaziá-la. Itens do sistema podem pedir senha de administrador."
        }
    }
}

/// Resultado da ação: quantos itens deram certo e, se houver, o que falhou e por quê.
struct ResultSheet: View {
    @ObservedObject var model: ScanModel
    let report: ActionReport
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: report.failures.isEmpty ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .font(.title2)
                    .foregroundStyle(report.failures.isEmpty ? Color.green : Color.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(report.failures.isEmpty ? "Pronto" : "Concluído com pendências").font(.title3.bold())
                    Text(summary).foregroundStyle(.secondary)
                }
            }
            if !report.failures.isEmpty {
                List(report.failures) { fail in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(fail.finding.title).bold().lineLimit(1)
                        Text(fail.reason).font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.vertical, 2)
                }
                .listStyle(.bordered(alternatesRowBackgrounds: true))
                .frame(minHeight: 160)
            }
            HStack {
                Spacer()
                if report.needsAdmin {
                    Button("Tentar como administrador") {
                        dismiss()
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { model.retryAsAdmin() }
                    }
                }
                Button("OK") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: report.failures.isEmpty ? 380 : 560)
        .frame(maxHeight: report.failures.isEmpty ? nil : 420)
    }

    private var summary: String {
        var s = "\(report.succeeded) \(report.succeeded == 1 ? "item processado" : "itens processados")"
        if !report.failures.isEmpty {
            s += " • \(report.failures.count) \(report.failures.count == 1 ? "falhou" : "falharam")"
            if report.needsAdmin { s += " (alguns precisam de senha de administrador)" }
        }
        return s
    }
}

struct DuplicateOptions: View {
    @ObservedObject var model: ScanModel

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Pastas:").bold()
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack {
                        ForEach(model.options.duplicateFolders, id: \.self) { f in
                            HStack(spacing: 4) {
                                Text(FS.tilde(f)).font(.callout)
                                Button { model.options.duplicateFolders.removeAll { $0 == f } } label: {
                                    Image(systemName: "xmark.circle.fill")
                                }.buttonStyle(.borderless)
                            }
                            .padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Capsule().fill(Color.secondary.opacity(0.15)))
                        }
                    }
                }
                Button("Adicionar pasta…") { addFolder() }
            }
            HStack {
                Text("Tamanho mínimo:").bold()
                Picker("", selection: $model.options.duplicateMinSize) {
                    Text("100 KB").tag(Int64(100_000))
                    Text("1 MB").tag(Int64(1_000_000))
                    Text("10 MB").tag(Int64(10_000_000))
                    Text("100 MB").tag(Int64(100_000_000))
                }.labelsHidden().frame(width: 120)
                Text("O mais antigo de cada grupo fica desmarcado (sugerido manter).").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    func addFolder() {
        let p = NSOpenPanel()
        p.canChooseDirectories = true
        p.canChooseFiles = false
        p.allowsMultipleSelection = true
        if p.runModal() == .OK {
            for u in p.urls where !model.options.duplicateFolders.contains(u.path) {
                model.options.duplicateFolders.append(u.path)
            }
        }
    }
}

struct UnusedOptions: View {
    @ObservedObject var model: ScanModel

    var body: some View {
        HStack {
            Text("Considerar sem uso após:").bold()
            Picker("", selection: $model.options.unusedDays) {
                Text("30 dias").tag(30)
                Text("60 dias").tag(60)
                Text("90 dias").tag(90)
                Text("6 meses").tag(180)
                Text("1 ano").tag(365)
            }.labelsHidden().frame(width: 120)
            Text("Apps da Apple e apps abertos agora são ignorados.").font(.caption).foregroundStyle(.secondary)
            Spacer()
        }
    }
}
