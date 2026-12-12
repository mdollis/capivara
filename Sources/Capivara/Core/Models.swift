import Foundation
import SwiftUI

enum Severity: Int, Comparable, CaseIterable {
    case ok = 0, info, low, medium, high

    static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }

    var label: String {
        switch self {
        case .ok: return "OK"
        case .info: return "Info"
        case .low: return "Baixo"
        case .medium: return "Médio"
        case .high: return "Alto"
        }
    }

    var color: Color {
        switch self {
        case .ok: return .green
        case .info: return .blue
        case .low: return .yellow
        case .medium: return .orange
        case .high: return .red
        }
    }

    var symbol: String {
        switch self {
        case .ok: return "checkmark.shield.fill"
        case .info: return "info.circle.fill"
        case .low: return "exclamationmark.circle.fill"
        case .medium: return "exclamationmark.triangle.fill"
        case .high: return "xmark.octagon.fill"
        }
    }
}

enum LaunchDomain: Hashable {
    case userAgent      // ~/Library/LaunchAgents
    case globalAgent    // /Library/LaunchAgents
    case daemon         // /Library/LaunchDaemons
}

enum FindingAction: Hashable {
    case none
    case trash
    case emptyTrash
    case uninstallApp
    case disableLaunchItem(label: String, domain: LaunchDomain)
    case killProcess
    case openURL(String)

    var isSelectable: Bool {
        switch self {
        case .none, .openURL: return false
        default: return true
        }
    }
}

struct Finding: Identifiable, Hashable {
    let id = UUID()
    var group: String
    var title: String
    var detail: String = ""
    var path: String? = nil
    var size: Int64 = 0
    var severity: Severity = .info
    var action: FindingAction = .none
    var preselected: Bool = false
    var pid: Int32? = nil
    var extraPaths: [String] = []
}

struct ScanOptions {
    var duplicateFolders: [String] = ["Documents", "Downloads", "Desktop", "Pictures", "Movies", "Music"]
        .map { FS.home + "/" + $0 }
    var duplicateMinSize: Int64 = 1_000_000
    var unusedDays: Int = 90
}

enum ModuleKind: String, CaseIterable, Identifiable {
    case junk, leftovers, unusedApps, duplicates, security, processes

    var id: String { rawValue }

    var title: String {
        switch self {
        case .junk: return "Lixo do sistema"
        case .leftovers: return "Resíduos de instalação"
        case .unusedApps: return "Apps sem uso"
        case .duplicates: return "Arquivos duplicados"
        case .security: return "Segurança e privacidade"
        case .processes: return "Processos e rede"
        }
    }

    var icon: String {
        switch self {
        case .junk: return "trash"
        case .leftovers: return "shippingbox"
        case .unusedApps: return "app.dashed"
        case .duplicates: return "doc.on.doc"
        case .security: return "lock.shield"
        case .processes: return "cpu"
        }
    }

    var summary: String {
        switch self {
        case .junk:
            return "Caches, logs, instaladores esquecidos, caches de desenvolvimento, backups de iPhone e a Lixeira."
        case .leftovers:
            return "Arquivos de apps que já foram desinstalados: suporte, preferências, containers e itens de inicialização quebrados."
        case .unusedApps:
            return "Apps que não são abertos há muito tempo, com remoção completa (app e arquivos relacionados)."
        case .duplicates:
            return "Arquivos com conteúdo idêntico (SHA-256) nas pastas escolhidas."
        case .security:
            return "Itens de inicialização, permissões de privacidade, extensões, proxies, certificados, espiões e acesso remoto."
        case .processes:
            return "O que está consumindo CPU e memória, conectado à internet, sem assinatura ou rodando de locais suspeitos."
        }
    }

    var actionLabel: String {
        switch self {
        case .processes: return "Encerrar selecionados"
        case .security: return "Desativar/remover selecionados"
        case .unusedApps: return "Desinstalar selecionados"
        default: return "Mover para a Lixeira"
        }
    }

    var showsSizes: Bool {
        switch self {
        case .security, .processes: return false
        default: return true
        }
    }

    var isSecurity: Bool { self == .security || self == .processes }
}

/// Thread-safe, throttled progress reporter used by scanners running off the main thread.
final class Reporter: @unchecked Sendable {
    private let handler: (String) -> Void
    private var last = Date.distantPast
    private let lock = NSLock()

    init(_ handler: @escaping (String) -> Void) { self.handler = handler }

    func report(_ message: String, force: Bool = false) {
        lock.lock()
        let now = Date()
        let should = force || now.timeIntervalSince(last) > 0.08
        if should { last = now }
        lock.unlock()
        if should { handler(message) }
    }
}
