using System;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace Capivara;

public enum SignKind { Windows, Microsoft, Signed, Unsigned, Invalid, Untrusted, Unknown }

public sealed record SignInfo(SignKind Kind, string Signer)
{
    public bool Trusted => Kind is SignKind.Windows or SignKind.Microsoft or SignKind.Signed;
    public bool IsMicrosoft => Kind is SignKind.Windows or SignKind.Microsoft;

    public string Text => Kind switch
    {
        SignKind.Windows => "Componente do Windows",
        SignKind.Microsoft => "Assinado pela Microsoft",
        SignKind.Signed => "Assinado: " + Signer,
        SignKind.Unsigned => "Sem assinatura digital",
        SignKind.Invalid => "Assinatura INVÁLIDA (arquivo alterado ou certificado revogado)",
        SignKind.Untrusted => "Assinatura não confiável" + (Signer.Length > 0 ? " (" + Signer + ")" : ""),
        _ => "Assinatura não verificada",
    };
}

public static class Sign
{
    static readonly ConcurrentDictionary<string, SignInfo> cache = new(StringComparer.OrdinalIgnoreCase);

    const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
    const int TRUST_E_CERT_SIGNATURE = unchecked((int)0x80096004);
    const int CERT_E_REVOKED = unchecked((int)0x800B010C);
    const int TRUST_E_EXPLICIT_DISTRUST = unchecked((int)0x800B0111);
    const int CERT_E_UNTRUSTEDROOT = unchecked((int)0x800B0109);
    const int CERT_E_CHAINING = unchecked((int)0x800B010A);
    const int CERT_E_UNTRUSTEDTESTROOT = unchecked((int)0x800B010D);
    const int CERT_E_EXPIRED = unchecked((int)0x800B0101);

    /// Locais onde só o Windows/TrustedInstaller grava; ali os binários costumam ser assinados por catálogo.
    static bool IsOsLocation(string path)
    {
        if (FS.IsUnder(path, FS.WinDir)) return true;
        foreach (var pf in new[] { FS.ProgramFiles, FS.ProgramFilesX86 })
        {
            if (string.IsNullOrEmpty(pf)) continue;
            foreach (var sub in new[] { "WindowsApps", "Windows Defender", "Windows Defender Advanced Threat Protection",
                                        "Windows Mail", "Windows Media Player", "Windows NT", "Windows Photo Viewer",
                                        "Windows Security", "Windows Sidebar", "WindowsPowerShell", "Internet Explorer",
                                        @"Common Files\microsoft shared", "ModifiableWindowsApps" })
                if (FS.IsUnder(path, Path.Combine(pf, sub))) return true;
        }
        return false;
    }

    public static SignInfo Check(string? path)
    {
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return new SignInfo(SignKind.Unknown, "");
        return cache.GetOrAdd(path, Compute);
    }

    static SignInfo Compute(string path)
    {
        int r;
        try { r = Native.VerifyFile(path); }
        catch { return new SignInfo(SignKind.Unknown, ""); }
        var signer = SignerOf(path);
        if (r == 0)
            return new SignInfo(signer.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ? SignKind.Microsoft : SignKind.Signed,
                                signer.Length > 0 ? signer : "?");
        if (r is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
            return IsOsLocation(path) ? new SignInfo(SignKind.Windows, "Microsoft") : new SignInfo(SignKind.Unsigned, "");
        if (r is TRUST_E_BAD_DIGEST or TRUST_E_CERT_SIGNATURE or CERT_E_REVOKED or TRUST_E_EXPLICIT_DISTRUST)
            return new SignInfo(SignKind.Invalid, signer);
        if (r is CERT_E_UNTRUSTEDROOT or CERT_E_CHAINING or CERT_E_UNTRUSTEDTESTROOT)
            return new SignInfo(SignKind.Untrusted, signer);
        if (r == CERT_E_EXPIRED)
            return new SignInfo(SignKind.Signed, signer.Length > 0 ? signer + " (certificado expirado)" : "certificado expirado");
        return IsOsLocation(path) ? new SignInfo(SignKind.Windows, "Microsoft") : new SignInfo(SignKind.Unknown, signer);
    }

    static readonly Regex org = new(@"(?:^|,\s*)O=(""[^""]+""|[^,]+)", RegexOptions.Compiled);
    static readonly Regex cn = new(@"(?:^|,\s*)CN=(""[^""]+""|[^,]+)", RegexOptions.Compiled);

    public static string SignerOf(string path)
    {
        try
        {
            var c = X509Certificate.CreateFromSignedFile(path);
            return NameFromSubject(c.Subject);
        }
        catch { return ""; }
    }

    public static string NameFromSubject(string subject)
    {
        var m = cn.Match(subject);
        if (!m.Success) m = org.Match(subject);
        return m.Success ? m.Groups[1].Value.Trim().Trim('"') : subject;
    }
}
