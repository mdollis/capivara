import SwiftUI
import AppKit

/// Logo oficial da Avni (variante escura no tema claro, variante para fundo escuro no tema escuro).
struct AvniLogo: View {
    @Environment(\.colorScheme) private var scheme
    var height: CGFloat = 20

    var body: some View {
        if let img = NSImage(named: scheme == .dark ? "avni-logo-escuro" : "avni-logo-claro") {
            Image(nsImage: img).resizable().interpolation(.high).aspectRatio(contentMode: .fit)
                .frame(height: height)
                .accessibilityLabel("Avni")
        } else {
            Text("avni").font(.system(size: height * 0.9, weight: .semibold))
        }
    }
}

/// Crédito exibido no rodapé da barra lateral.
struct AvniCredit: View {
    var body: some View {
        Button(action: Branding.showAbout) {
            AvniLogo(height: 20)
            .frame(maxWidth: .infinity, alignment: .center)
            .padding(.horizontal, 16).padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Sobre o Capivara")
    }
}

enum Branding {
    static let creditLine = "Capivara foi criado pela Avni."

    /// Janela "Sobre o Capivara" com a logo e os créditos da Avni.
    @MainActor static func showAbout() {
        let credits = NSMutableAttributedString()
        let center = NSMutableParagraphStyle()
        center.alignment = .center
        if let logo = NSImage(named: "avni-logo-claro") {
            let ratio = logo.size.width / max(logo.size.height, 1)
            let attachment = NSTextAttachment()
            attachment.image = logo
            attachment.bounds = CGRect(x: 0, y: 0, width: 26 * ratio, height: 26)
            credits.append(NSAttributedString(attachment: attachment))
            credits.append(NSAttributedString(string: "\n\n"))
        }
        credits.append(NSAttributedString(
            string: "\(creditLine)\nLimpeza e segurança para o seu Mac.\n\n© \(Calendar.current.component(.year, from: Date())) Avni. Todos os direitos reservados.",
            attributes: [.font: NSFont.systemFont(ofSize: 11), .foregroundColor: NSColor.labelColor]))
        credits.addAttribute(.paragraphStyle, value: center, range: NSRange(location: 0, length: credits.length))

        NSApp.orderFrontStandardAboutPanel(options: [
            .applicationName: "Capivara",
            .credits: credits,
            NSApplication.AboutPanelOptionKey(rawValue: "Copyright"): "© Avni",
        ])
        NSApp.activate(ignoringOtherApps: true)
    }
}
