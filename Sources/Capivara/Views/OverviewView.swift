import SwiftUI

struct OverviewView: View {
    @EnvironmentObject var state: AppState
    @Binding var nav: NavItem?
    @State private var fda = true

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(alignment: .center, spacing: 16) {
                    Image(nsImage: NSApp.applicationIconImage)
                        .resizable().frame(width: 64, height: 64)
                    Text("Capivara").font(.largeTitle.bold())
                    Spacer()
                    Button {
                        Task { await state.scanAll() }
                    } label: {
                        Label(state.runningAll ? "Puxando a capivara…" : "Puxar a capivara", systemImage: "magnifyingglass")
                            .padding(.horizontal, 8).padding(.vertical, 4)
                    }
                    .buttonStyle(.borderedProminent).controlSize(.large)
                    .disabled(state.runningAll)
                }

                if !fda {
                    HStack(spacing: 12) {
                        Image(systemName: "lock.trianglebadge.exclamationmark").font(.title2).foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Conceda “Acesso Total ao Disco” para uma análise completa").bold()
                            Text("Sem isso, o Capivara não consegue ler permissões de privacidade (câmera, microfone, gravação de tela, teclado), a Lixeira e algumas pastas protegidas. Depois de conceder, reabra o app.")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Abrir Ajustes") { openURL(SecurityScanner.fdaURL) }
                    }
                    .padding().background(RoundedRectangle(cornerRadius: 10).fill(Color.orange.opacity(0.12)))
                }

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 280), spacing: 16)], spacing: 16) {
                    ForEach(ModuleKind.allCases) { k in
                        ModuleCard(model: state.model(k)) { nav = .module(k) }
                    }
                }

                Text("“Puxar a capivara” aqui na visão geral roda todos os módulos exceto Arquivos duplicados, que depende das pastas que você escolher. A detecção de malware é heurística (assinaturas digitais, locais suspeitos, nomes conhecidos e comportamentos) e complementa — não substitui — o XProtect da Apple.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            .padding(24)
        }
        .onAppear { fda = state.hasFullDiskAccess }
    }
}

struct ModuleCard: View {
    @ObservedObject var model: ScanModel
    var open: () -> Void

    var body: some View {
        Button(action: open) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Image(systemName: model.kind.icon).font(.title2).foregroundStyle(.tint)
                    Text(model.kind.title).font(.headline)
                    Spacer()
                    if model.isScanning { ProgressView().controlSize(.small) }
                }
                Text(model.kind.summary).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true).lineLimit(3)
                Spacer(minLength: 0)
                Divider()
                resultLine
            }
            .padding(14)
            .frame(maxWidth: .infinity, minHeight: 160, alignment: .topLeading)
            .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.secondary.opacity(0.2)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder var resultLine: some View {
        if model.isScanning {
            Text(model.status).font(.caption).foregroundStyle(.secondary).lineLimit(1)
        } else if model.lastScan == nil {
            Text("Ainda não analisado").font(.caption).foregroundStyle(.secondary)
        } else if model.kind.isSecurity {
            let high = model.highCount, med = model.findings.filter { $0.severity == .medium }.count
            HStack(spacing: 12) {
                if high + med == 0 {
                    Label("Nada preocupante encontrado", systemImage: "checkmark.shield.fill").foregroundStyle(.green)
                } else {
                    if high > 0 { Label("\(high) alto", systemImage: Severity.high.symbol).foregroundStyle(.red) }
                    if med > 0 { Label("\(med) médio", systemImage: Severity.medium.symbol).foregroundStyle(.orange) }
                }
            }.font(.callout.bold())
        } else {
            let n = model.findings.filter { $0.action.isSelectable }.count
            Text(n == 0 ? "Nada encontrado" : "\(n) itens • \(FS.fmt(model.totalSize)) recuperáveis")
                .font(.callout.bold())
        }
    }
}

func openURL(_ s: String) {
    if let u = URL(string: s) { NSWorkspace.shared.open(u) }
}
