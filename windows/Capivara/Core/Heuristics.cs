using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace Capivara;

public static class Heuristics
{
    /// Processos cujo encerramento derruba a sessão ou o sistema (nome sem .exe, minúsculo).
    public static readonly HashSet<string> CriticalProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso",
        "svchost", "fontdrvhost", "dwm", "memory compression", "memcompression", "secure system", "sihost",
        "ctfmon", "explorer", "taskhostw", "spoolsv", "audiodg", "msmpeng", "mssense", "securityhealthservice",
        "wudfhost", "conhost", "startmenuexperiencehost", "shellexperiencehost", "searchhost", "textinputhost",
    };

    /// Binários do Windows que só deveriam existir na pasta do sistema.
    static readonly HashSet<string> systemNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "winlogon.exe", "wininit.exe", "services.exe",
        "spoolsv.exe", "taskhostw.exe", "dwm.exe", "rundll32.exe", "conhost.exe", "dllhost.exe", "ctfmon.exe",
        "sihost.exe", "searchindexer.exe", "wmiprvse.exe", "lsm.exe", "taskmgr.exe", "regsvr32.exe", "explorer.exe",
    };

    public static string? Masquerade(string path)
    {
        var name = Path.GetFileName(path);
        if (!systemNames.Contains(name)) return null;
        return FS.IsUnder(path, FS.WinDir) ? null : $"usa o nome de um componente do Windows ({name}) fora da pasta do sistema";
    }

    public static string? SuspiciousLocation(string path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        var dir = Path.GetDirectoryName(path) ?? "";
        if (FS.IsUnder(path, FS.Temp) || FS.IsUnder(path, Path.Combine(FS.WinDir, "Temp"))
            || path.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase))
            return "roda a partir de pasta temporária";
        if (FS.IsUnder(path, FS.Public)) return @"roda a partir de C:\Users\Public";
        if (FS.IsUnder(path, FS.Downloads)) return "roda a partir da pasta Downloads";
        if (path.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase)) return "roda de dentro da Lixeira";
        foreach (var root in new[] { FS.AppData, FS.LocalAppData, FS.ProgramData, FS.LocalLow })
            if (string.Equals(dir.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                return $"fica solto na raiz de {Path.GetFileName(root)}";
        try
        {
            var d = new DirectoryInfo(dir);
            while (d != null && FS.IsUnder(d.FullName, FS.Home))
            {
                if (d.Attributes.HasFlag(FileAttributes.Hidden) && !d.Name.Equals("AppData", StringComparison.OrdinalIgnoreCase)
                    && !d.Name.StartsWith('.'))
                    return $"fica em pasta oculta ({d.Name})";
                d = d.Parent;
            }
        }
        catch { }
        return null;
    }

    static readonly Regex encoded = new(@"\s[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedcommand)?\s+[a-z0-9+/=]{20,}", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex hidden = new(@"[-/]w(i|in|ind|indo|indow|indows|indowst|indowsty|indowstyl|indowstyle)?\s+h(i|id|idd|idde|idden)?\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex download = new(@"downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|net\.webclient|start-bitstransfer|\biex\b|invoke-expression|frombase64string", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex wshScript = new(@"\b(wscript|cscript)(\.exe)?\b.*\.(vbs|vbe|js|jse|wsf|wsh)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// Linhas de comando típicas de malware: baixar e executar código, scripts ocultos, LOLBins.
    public static string? DangerousCommand(string? cmd)
    {
        if (string.IsNullOrWhiteSpace(cmd)) return null;
        var c = cmd.ToLowerInvariant();
        if (c.Contains("powershell") || c.Contains("pwsh"))
        {
            if (encoded.IsMatch(" " + c + " ")) return "PowerShell com comando codificado (escondido)";
            if (download.IsMatch(c)) return "PowerShell que baixa e executa código";
            if (hidden.IsMatch(c)) return "PowerShell em janela oculta";
        }
        if (c.Contains("mshta")) return "mshta (executa HTML/script)";
        if (wshScript.IsMatch(c)) return "script do Windows Script Host (VBScript/JScript)";
        if (c.Contains("regsvr32") && (c.Contains("/i:http") || c.Contains("scrobj"))) return "regsvr32 carregando script remoto";
        if (c.Contains("rundll32") && (c.Contains("javascript:") || c.Contains("http://") || c.Contains("https://")))
            return "rundll32 executando script ou endereço da internet";
        if (c.Contains("certutil") && (c.Contains("-urlcache") || c.Contains("-decode") || c.Contains("/urlcache")))
            return "certutil baixando ou decodificando arquivo";
        if (c.Contains("bitsadmin") && c.Contains("/transfer")) return "bitsadmin baixando arquivo";
        if ((c.Contains("cmd") || c.Contains("curl") || c.Contains("wget")) && (c.Contains("http://") || c.Contains("https://"))
            && (c.Contains("&") || c.Contains("|") || c.Contains("start ")))
            return "comando que baixa algo da internet ao iniciar";
        return null;
    }

    static readonly Regex unquotedExe = new(@"^(.+?\.(exe|com|bat|cmd|lnk|vbs|vbe|js|jse|wsf|ps1|scr|dll|msi|cpl|hta))(?=\s|,|$)",
                                           RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// Extrai o caminho do executável de uma linha de comando. null quando não dá para saber.
    public static string? ExePath(string? cmd)
    {
        if (string.IsNullOrWhiteSpace(cmd)) return null;
        var c = FS.Expand(cmd.Trim());
        string candidate;
        if (c.StartsWith('"'))
        {
            int end = c.IndexOf('"', 1);
            candidate = end > 0 ? c[1..end] : c.Trim('"');
        }
        else
        {
            var m = unquotedExe.Match(c);
            candidate = m.Success ? m.Groups[1].Value : c.Split(' ', 2)[0];
        }
        candidate = candidate.Trim();
        if (candidate.StartsWith(@"\??\")) candidate = candidate[4..];
        if (candidate.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) candidate = Path.Combine(FS.WinDir, candidate[12..]);
        else if (candidate.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) candidate = Path.Combine(FS.WinDir, candidate);
        if (candidate.Length == 0) return null;
        try
        {
            if (Path.IsPathRooted(candidate) && candidate.Length > 2 && candidate[1] == ':') return Path.GetFullPath(candidate);
        }
        catch { return null; }
        if (candidate.Contains('\\') || candidate.Contains('/')) return null;
        var dirs = new List<string> { FS.System32, FS.WinDir, Path.Combine(FS.System32, "WindowsPowerShell", "v1.0") };
        dirs.AddRange((Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries));
        foreach (var d in dirs)
        {
            try
            {
                var p = Path.Combine(d.Trim(), candidate);
                if (File.Exists(p)) return p;
                if (!Path.HasExtension(candidate) && File.Exists(p + ".exe")) return p + ".exe";
            }
            catch { }
        }
        return null;
    }

    /// O caminho é de um disco que não está conectado (pendrive, rede)? Então não dá para dizer que quebrou.
    public static bool OnMissingDrive(string path)
    {
        try
        {
            var root = Path.GetPathRoot(path);
            if (string.IsNullOrEmpty(root)) return true;
            if (root.StartsWith(@"\\")) return true;
            return !Directory.Exists(root);
        }
        catch { return true; }
    }

    /// O executável sumiu de verdade (e não só está num disco desconectado ou numa pasta sem permissão)?
    public static bool IsMissing(string? exe)
    {
        if (exe == null) return false;
        if (File.Exists(exe)) return false;
        if (OnMissingDrive(exe)) return false;
        var dir = Path.GetDirectoryName(exe);
        if (dir != null && Directory.Exists(dir) && !FS.CanRead(dir)) return false;
        return true;
    }

    // ---- Listas de nomes conhecidos (comparadas sem acentos/espaços) ---------------------------

    public static readonly string[] Malware =
    {
        "njrat", "darkcomet", "quasarrat", "asyncrat", "remcos", "nanocore", "agenttesla", "formbook", "lokibot",
        "redline", "raccoonstealer", "vidarstealer", "lummastealer", "emotet", "trickbot", "qakbot", "qbot", "icedid",
        "xworm", "dcrat", "warzonerat", "netwire", "orcusrat", "xmrig", "wajam", "superfish", "conduitsearch",
        "mywebsearch", "babylontoolbar", "segurazo", "pcoptimizerpro", "bytefence", "searchprotect", "browsefox",
        "opencandy", "crossrider", "installcore", "lollipop", "shieldappsscanguard", "onesafepc",
    };

    public static readonly string[] Miners =
    {
        "xmrig", "minerd", "cpuminer", "cgminer", "bfgminer", "ethminer", "nbminer", "trex", "xmrstak",
        "nicehash", "phoenixminer", "lolminer", "gminer", "teamredminer", "srbminer", "nanominer",
    };

    public static readonly string[] Spyware =
    {
        "flexispy", "mspy", "spyrix", "refog", "webwatcher", "hoverwatch", "kidlogger", "elitekeylogger",
        "teramind", "activtrak", "hubstaff", "timedoctor", "veriato", "interguard", "kickidler", "realtimespy",
        "spytech", "perfectkeylogger", "keylogger", "spyagent", "workpuls", "insightful", "controlio",
        "clevercontrol", "staffcop", "pctattletale", "monitask", "desktime", "currentware", "sentrypc",
        "ardamax", "revealerkeylogger", "actualkeylogger", "wolfeye", "bestxsoftware", "netvizor", "softactivity",
    };

    public static readonly string[] RemoteAccess =
    {
        "teamviewer", "anydesk", "rustdesk", "splashtop", "logmein", "gotomypc", "screenconnect", "connectwise",
        "bomgar", "beyondtrust", "remotepc", "chromeremotedesktop", "remotedesktophost", "parsec", "ammyy",
        "supremo", "netsupport", "dameware", "realvnc", "tightvnc", "ultravnc", "tigervnc", "nomachine",
        "zohoassist", "getscreen", "dwservice", "meshagent", "ateraagent", "ninjarmm", "kaseya", "ultraviewer",
        "radmin", "aeroadmin", "litemanager", "remoteutilities", "action1", "simplehelp",
    };

    public static string? Match(string s, string[] list)
    {
        var n = FS.Normalize(s);
        return list.FirstOrDefault(n.Contains);
    }
}

public static class Safety
{
    static readonly string[] allowedUnderWindows =
    {
        @"Temp", @"SoftwareDistribution\Download", @"Minidump", @"MEMORY.DMP", @"LiveKernelReports",
    };

    /// Caminhos que nunca podem ser removidos, não importa o que um scanner diga.
    public static bool IsProtected(string raw)
    {
        string p;
        try { p = Path.GetFullPath(raw).TrimEnd('\\'); }
        catch { return true; }
        if (p.Length <= 3) return true; // raiz de disco
        var exact = new[]
        {
            FS.WinDir, FS.ProgramFiles, FS.ProgramFilesX86, FS.ProgramData, Path.GetDirectoryName(FS.Home) ?? @"C:\Users",
            FS.Home, FS.Documents, FS.Desktop, FS.Downloads, FS.Pictures, FS.Videos, FS.Music, FS.Public,
            FS.AppData, FS.LocalAppData, FS.LocalLow, Path.Combine(FS.Home, "AppData"), FS.Temp,
            FS.StartMenuUser, FS.StartMenuCommon, FS.StartupUser, FS.StartupCommon,
            Path.Combine(FS.AppData, "Microsoft"), Path.Combine(FS.LocalAppData, "Microsoft"),
            Path.Combine(FS.ProgramData, "Microsoft"), Path.Combine(FS.LocalAppData, "Packages"),
            Path.Combine(FS.LocalAppData, "Programs"),
        };
        foreach (var e in exact)
            if (!string.IsNullOrEmpty(e) && string.Equals(p, e.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return true;
        if (FS.IsUnder(p, FS.WinDir))
        {
            foreach (var a in allowedUnderWindows)
            {
                var full = Path.Combine(FS.WinDir, a);
                if (FS.IsUnder(p, full) || string.Equals(p, full, StringComparison.OrdinalIgnoreCase)) return false;
            }
            return true;
        }
        if (p.Contains(@"\System Volume Information", StringComparison.OrdinalIgnoreCase)) return true;
        if (p.Contains(@"\$Recycle.Bin", StringComparison.OrdinalIgnoreCase)) return true;
        if (FS.IsUnder(p, Path.Combine(FS.ProgramFiles, "WindowsApps"))) return true;
        return false;
    }
}
