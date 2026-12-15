using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using Microsoft.Win32;

namespace Capivara;

public sealed class InstalledProgram
{
    public string Name = "";
    public string Publisher = "";
    public string Version = "";
    public string? InstallDir;
    public string? MainExe;
    public string? Uninstall;
    public string KeyPath = "";
    public DateTime? InstallDate;
    public long EstimatedSize;
    public bool SystemComponent;
    public bool IsUpdate;
    public bool WindowsInstaller;
}

public static class Installed
{
    static readonly object gate = new();
    static List<InstalledProgram>? cached;
    static DateTime cachedAt;

    static readonly string[] roots =
    {
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        @"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
        @"HKCU\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    };

    public static List<InstalledProgram> Programs(bool refresh = false)
    {
        lock (gate)
        {
            if (!refresh && cached != null && (DateTime.Now - cachedAt).TotalSeconds < 60) return cached;
            var list = new List<InstalledProgram>();
            foreach (var root in roots)
            {
                using var rk = Reg.Open(root);
                foreach (var sub in Reg.SubKeys(rk))
                {
                    try
                    {
                        using var k = rk!.OpenSubKey(sub);
                        if (k == null) continue;
                        var name = Reg.Str(k, "DisplayName");
                        if (string.IsNullOrWhiteSpace(name)) continue;
                        var p = new InstalledProgram
                        {
                            Name = name.Trim(),
                            Publisher = Reg.Str(k, "Publisher")?.Trim() ?? "",
                            Version = Reg.Str(k, "DisplayVersion") ?? "",
                            Uninstall = Reg.Str(k, "UninstallString"),
                            KeyPath = root + "\\" + sub,
                            EstimatedSize = (Reg.Num(k, "EstimatedSize") ?? 0) * 1024,
                            SystemComponent = Reg.Num(k, "SystemComponent") == 1,
                            WindowsInstaller = Reg.Num(k, "WindowsInstaller") == 1,
                        };
                        var rel = Reg.Str(k, "ReleaseType") ?? "";
                        p.IsUpdate = Reg.Str(k, "ParentKeyName") != null || rel.Contains("Update", StringComparison.OrdinalIgnoreCase)
                                     || rel.Contains("Hotfix", StringComparison.OrdinalIgnoreCase);
                        if (DateTime.TryParseExact(Reg.Str(k, "InstallDate") ?? "", "yyyyMMdd", CultureInfo.InvariantCulture,
                                                   DateTimeStyles.None, out var d)) p.InstallDate = d;
                        var icon = Reg.Str(k, "DisplayIcon");
                        var iconExe = icon == null ? null : Heuristics.ExePath(icon.Split(',')[0]);
                        if (iconExe != null && iconExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !IsInstallerCache(iconExe))
                            p.MainExe = iconExe;
                        var loc = Reg.Str(k, "InstallLocation")?.Trim().Trim('"').TrimEnd('\\');
                        if (!string.IsNullOrEmpty(loc) && Directory.Exists(loc) && !IsTooBroad(loc)) p.InstallDir = loc;
                        else if (p.MainExe != null && !IsTooBroad(Path.GetDirectoryName(p.MainExe)!)) p.InstallDir = Path.GetDirectoryName(p.MainExe);
                        else
                        {
                            var un = Heuristics.ExePath(p.Uninstall);
                            if (un != null && !IsInstallerCache(un) && !FS.IsUnder(un, FS.WinDir))
                            {
                                var dir = Path.GetDirectoryName(un);
                                if (dir != null && !IsTooBroad(dir)) p.InstallDir = dir;
                            }
                        }
                        list.Add(p);
                    }
                    catch { }
                }
            }
            cached = list;
            cachedAt = DateTime.Now;
            return list;
        }
    }

    static bool IsInstallerCache(string p) =>
        FS.IsUnder(p, Path.Combine(FS.WinDir, "Installer")) || p.Contains(@"\Package Cache\", StringComparison.OrdinalIgnoreCase)
        || p.Contains(@"\Installer\", StringComparison.OrdinalIgnoreCase);

    /// Pastas genéricas demais para representar um único programa.
    public static bool IsTooBroad(string dir)
    {
        var d = dir.TrimEnd('\\');
        if (d.Length <= 3) return true;
        foreach (var b in new[] { FS.ProgramFiles, FS.ProgramFilesX86, FS.WinDir, FS.System32, FS.ProgramData, FS.AppData,
                                  FS.LocalAppData, Path.Combine(FS.LocalAppData, "Programs"), FS.Home,
                                  Path.Combine(FS.ProgramFiles, "Common Files"), Path.Combine(FS.ProgramFilesX86, "Common Files") })
            if (string.Equals(d, b.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return true;
        return FS.IsUnder(d, FS.WinDir);
    }

    /// Famílias de pacotes da Microsoft Store instalados para o usuário (ex.: Microsoft.WindowsCalculator_8wekyb3d8bbwe).
    public static HashSet<string> AppxFamilies()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var k = Reg.Open(@"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages");
        foreach (var full in Reg.SubKeys(k))
        {
            var parts = full.Split('_');
            if (parts.Length >= 5) set.Add(parts[0] + "_" + parts[^1]);
        }
        using var fam = Reg.Open(@"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Families");
        foreach (var f in Reg.SubKeys(fam)) set.Add(f);
        return set;
    }
}

/// Tudo o que indica que um nome de pasta pertence a algo instalado ou em uso.
public sealed class KnownNames
{
    readonly HashSet<string> exact = new();
    readonly List<string> tokens = new();

    public KnownNames(Reporter r)
    {
        r.Report("Indexando programas instalados…", true);
        foreach (var p in Installed.Programs(refresh: true))
        {
            AddToken(p.Name);
            AddToken(p.Publisher);
            foreach (var w in p.Name.Split(' ', '-', '_', '.', '(', ')'))
                if (w.Length >= 5) AddToken(w);
            if (p.InstallDir != null) AddPath(p.InstallDir);
            if (p.MainExe != null) AddPath(p.MainExe);
        }
        r.Report("Indexando pastas de programas…", true);
        foreach (var root in new[] { FS.ProgramFiles, FS.ProgramFilesX86, Path.Combine(FS.LocalAppData, "Programs") })
        {
            foreach (var d in FS.Dirs(root))
            {
                AddExact(d);
                foreach (var s in FS.Dirs(Path.Combine(root, d))) AddExact(s);
            }
        }
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                var path = Native.ProcessPath(proc.Id);
                if (path != null) AddPath(path);
            }
            catch { }
            finally { proc.Dispose(); }
        }
        foreach (var s in Startup.All(includeMicrosoft: true))
            if (s.Exe != null) AddPath(s.Exe);
        foreach (var f in Installed.AppxFamilies()) AddToken(f.Split('_')[0]);
    }

    void AddExact(string name)
    {
        var n = FS.Normalize(name);
        if (n.Length >= 2) exact.Add(n);
    }

    void AddToken(string s)
    {
        var n = FS.Normalize(s);
        if (n.Length >= 4) tokens.Add(n);
        if (n.Length >= 2) exact.Add(n);
    }

    void AddPath(string path)
    {
        foreach (var part in path.Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            var noExt = part.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? part[..^4] : part;
            AddExact(noExt);
        }
    }

    public bool IsKnown(string folderName)
    {
        var n = FS.Normalize(folderName);
        if (n.Length < 3) return true; // curto demais para comparar com segurança
        if (exact.Contains(n)) return true;
        foreach (var t in tokens)
            if (t.Contains(n) || (n.Length >= 5 && n.Contains(t))) return true;
        return false;
    }
}
