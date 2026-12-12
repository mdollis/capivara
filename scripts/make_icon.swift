// Gera o ícone do Capivara: capivara minimalista com lupa sobre o gradiente da Avni.
// Uso: swift scripts/make_icon.swift saida.png
import AppKit

let out = CommandLine.arguments[1]
let S: CGFloat = 1024

func rgb(_ hex: UInt32, _ a: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255,
            blue: CGFloat(hex & 0xff) / 255, alpha: a)
}

let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(S), pixelsHigh: Int(S), bitsPerSample: 8,
                           samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                           bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

// Fundo: quadrado arredondado (grade de ícones do macOS) com o gradiente Avni
let bg = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 186, yRadius: 186)
NSGradient(colors: [rgb(0x3C5CC6), rgb(0x8B47BD), rgb(0xD7348A)], atLocations: [0, 0.5, 1],
           colorSpace: .sRGB)!.draw(in: bg, angle: -45)

// Capivara (de perfil, olhando para a direita) — formas simples e chapadas
let fur = rgb(0xF3D9B8)       // bege claro
let furDark = rgb(0xC99A6B)   // detalhes
let ink = rgb(0x3A2418)

let body = NSBezierPath(roundedRect: NSRect(x: 196, y: 330, width: 430, height: 262), xRadius: 131, yRadius: 131)
let head = NSBezierPath(roundedRect: NSRect(x: 488, y: 452, width: 336, height: 184), xRadius: 70, yRadius: 70)
let legBack = NSBezierPath(roundedRect: NSRect(x: 250, y: 270, width: 76, height: 116), xRadius: 34, yRadius: 34)
let legFront = NSBezierPath(roundedRect: NSRect(x: 486, y: 270, width: 76, height: 116), xRadius: 34, yRadius: 34)
fur.setFill()
for p in [legBack, legFront, body, head] { p.fill() }

// Orelha, olho e narina
furDark.setFill()
NSBezierPath(ovalIn: NSRect(x: 528, y: 606, width: 60, height: 56)).fill()
ink.setFill()
NSBezierPath(ovalIn: NSRect(x: 628, y: 570, width: 30, height: 30)).fill()
NSBezierPath(roundedRect: NSRect(x: 796, y: 556, width: 16, height: 26), xRadius: 8, yRadius: 8).fill()

// Lupa: lente à frente, cabo para baixo/direita
let lensCenter = CGPoint(x: 700, y: 352)
let lensR: CGFloat = 108
let handle = NSBezierPath()
handle.move(to: CGPoint(x: lensCenter.x + lensR * 0.72, y: lensCenter.y - lensR * 0.72))
handle.line(to: CGPoint(x: 852, y: 196))
handle.lineWidth = 58
handle.lineCapStyle = .round
rgb(0x2B1B4F).setStroke()
handle.stroke()

let lens = NSBezierPath(ovalIn: NSRect(x: lensCenter.x - lensR, y: lensCenter.y - lensR, width: lensR * 2, height: lensR * 2))
rgb(0xFFFFFF, 0.28).setFill()
lens.fill()
lens.lineWidth = 40
NSColor.white.setStroke()
lens.stroke()
// brilho da lente
let shine = NSBezierPath()
shine.appendArc(withCenter: lensCenter, radius: lensR * 0.62, startAngle: 110, endAngle: 160)
shine.lineWidth = 18
shine.lineCapStyle = .round
NSColor.white.withAlphaComponent(0.9).setStroke()
shine.stroke()

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: out))
