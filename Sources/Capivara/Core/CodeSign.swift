import Foundation
import Security

enum SignKind: Equatable {
    case apple, signed, adhoc, unsigned, invalid, missing
}

struct SignInfo {
    var kind: SignKind
    var team: String? = nil
    var authority: String? = nil

    var text: String {
        switch kind {
        case .apple: return "Assinado pela Apple"
        case .signed:
            let who = authority.map { $0.replacingOccurrences(of: "Developer ID Application: ", with: "") } ?? "desenvolvedor"
            return "Assinado: \(who)" + (team.map { " [\($0)]" } ?? "")
        case .adhoc: return "Assinatura ad-hoc (sem identidade verificada)"
        case .unsigned: return "SEM assinatura digital"
        case .invalid: return "Assinatura INVÁLIDA (arquivo modificado?)"
        case .missing: return "Arquivo não encontrado"
        }
    }
}

enum CodeSign {
    private static var cache: [String: SignInfo] = [:]
    private static let lock = NSLock()

    /// Paths on the sealed system volume are Apple-signed by construction.
    static func isSystemPath(_ p: String) -> Bool {
        ["/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/"].contains { p.hasPrefix($0) }
    }

    static func check(_ path: String) -> SignInfo {
        lock.lock()
        if let c = cache[path] { lock.unlock(); return c }
        lock.unlock()
        let r = compute(path)
        lock.lock(); cache[path] = r; lock.unlock()
        return r
    }

    private static func compute(_ path: String) -> SignInfo {
        if isSystemPath(path) { return SignInfo(kind: .apple) }
        guard FS.exists(path) else { return SignInfo(kind: .missing) }

        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &staticCode) == errSecSuccess,
              let code = staticCode else { return SignInfo(kind: .unsigned) }

        var infoCF: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(code, infoFlags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any] else { return SignInfo(kind: .unsigned) }

        guard info[kSecCodeInfoIdentifier as String] != nil else { return SignInfo(kind: .unsigned) }

        let flags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let team = info[kSecCodeInfoTeamIdentifier as String] as? String
        var authority: String?
        if let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate], let first = certs.first {
            authority = SecCertificateCopySubjectSummary(first) as String?
        }

        let checkFlags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        if SecStaticCodeCheckValidity(code, checkFlags, nil) != errSecSuccess {
            return SignInfo(kind: .invalid, team: team, authority: authority)
        }
        if flags & 0x0002 != 0 { // kSecCodeSignatureAdhoc
            return SignInfo(kind: .adhoc)
        }
        var req: SecRequirement?
        if SecRequirementCreateWithString("anchor apple" as CFString, [], &req) == errSecSuccess, let req,
           SecStaticCodeCheckValidity(code, checkFlags, req) == errSecSuccess {
            return SignInfo(kind: .apple, team: team, authority: authority)
        }
        return SignInfo(kind: .signed, team: team, authority: authority)
    }
}
