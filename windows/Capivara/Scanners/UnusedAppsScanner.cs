using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;

namespace Capivara;

public static class UnusedAppsScanner
{
    /// Drivers, bibliotecas e componentes que nunca são "abertos" pelo usuário.
    static readonly string[] skipName =
    {
        "driver", "runtime", "redistributable", "sdk", "framework", "webview2", "update", "service pack", ".net",
        "visual c++", "directx", "vcredist", "language pack", "plugin", "plug-in", "codec", "java", "chipset",
        "firmware", "bios", "audio", "bluetooth", "wi-fi", "wifi", "ethernet", "printer", "impressora", "scanner",
        "touchpad", "graphics", "gráfico", "bonjour", "management engine", "rapid storage", "serial io", "openssl",
    };

    static readonly string[] skipPublisher =
    {
        "microsoft", "intel", "nvidia", "advanced micro devices", "amd", "realtek", "qualcomm", "dolby", "synaptics",
        "elan", "conexant", "waves", "broadcom", "mediatek", "rivet", "killer", "logitech", "apple inc",
    };

    static readonly Dictionary<string, string> knownFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        ["{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}"] = FS.System32,
        ["{6D809377-6AF0-444B-8957-A3773F02200E}"] = FS.ProgramFiles,
        ["{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}"] = FS.ProgramFilesX86,
        ["{F38BF404-1D43-42F2-9305-67DE0B28FC23}"] = FS.WinDir,
        ["{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}"] = Path.Combine(FS.WinDir, "SysWOW64"),
        ["{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}"] = FS.LocalAppData,
        ["{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}"] = FS.AppData,
        ["{374DE290-123F-4565-9164-39C4925E467B}"] = FS.Downloads,
        ["{5E6C858F-0E22-4760-9AFE-EA3317B67173}"] = FS.Home,
        ["{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}"] = FS.StartMenuUser,
        ["{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}"] = FS.StartMenuCommon,
        ["{9E3995AB-1F9C-4F13-B827-48B24B6C7174}"] = Path.Combine(FS.AppData, @"Microsoft\Internet Explorer\Quick Launch\User Pinned"),
    };

    static string Rot13(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
            sb.Append(c switch
            {
                >= 'a' and <= 'z' => (char)('a' + (c - 'a' + 13) % 26),
                >= 'A' and <= 'Z' => (char)('A' + (c - 'A' + 13) % 26),
                _ => c,
            });
        return sb.ToString();
    }

    static string? ResolveKnown(string name)
    {
        if (name.StartsWith('{'))
        {
            var end = name.IndexOf('}');
            if (end < 0) return null;
            if (!knownFolders.TryGetValue(name[..(end + 1)], out var root)) return null;
            return root + name[(end + 1)..];
        }
        return name.Length > 2 && name[1] == ':' ? name : null;
    }

    /// Último uso de cada executável, pelo histórico que o próprio Windows mantém.
    static Dictionary<string, DateTime> UsageHistory(Reporter r)
    {
        var map = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        void Note(string? path, DateTime when)
        {
            if (path == null || when.Year < 2005 || when > DateTime.Now.AddDays(1)) return;
            if (!map.TryGetValue(path, out var cur) || when > cur) map[path] = when;
        }

        // UserAssist: aberturas pelo Explorer e pelo menu Iniciar.
        r.Report("Lendo o histórico de uso (UserAssist)…", true);
        using (var ua = Reg.Open(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"))
        {
            foreach (var guid in Reg.SubKeys(ua))
            {
                using var count = ua!.OpenSubKey(guid + @"\Count");
                foreach (var v in Reg.Values(count))
                {
                    var data = Reg.Bin(count, v);
                    if (data == null || data.Length < 68) continue;
                    var ft = BitConverter.ToInt64(data, 60);
                    if (ft <= 0) continue;
                    DateTime when;
                    try { when = DateTime.FromFileTime(ft); } catch { continue; }
                    var path = ResolveKnown(Rot13(v));
                    if (path == null) continue;
                    if (path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        var s = File.Exists(path) ? Com.Shortcut(path) : null;
                        if (s != null && s.Value.target.Length > 0) Note(s.Value.target, when);
                    }
                    else Note(path, when);
                }
            }
        }

        // BAM: última execução de cada programa (pode exigir administrador).
        r.Report("Lendo o histórico de uso (BAM)…", true);
        try
        {
            var sid = WindowsIdentity.GetCurrent().User?.Value;
            var devices = Native.DeviceMap();
            foreach (var root in new[] { @"HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\", @"HKLM\SYSTEM\CurrentControlSet\Services\bam\UserSettings\" })
            {
                using var k = Reg.Open(root + sid);
                foreach (var v in Reg.Values(k))
                {
                    var data = Reg.Bin(k, v);
                    if (data == null || data.Length < 8 || !v.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) continue;
                    var dev = devices.Keys.FirstOrDefault(d => v.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase));
                    if (dev == null) continue;
                    try { Note(devices[dev] + v[dev.Length..], DateTime.FromFileTimeUtc(BitConverter.ToInt64(data, 0)).ToLocalTime()); }
                    catch { }
                }
            }
        }
        catch { }

        // Prefetch: só com administrador; registra pelo nome do executável.
        var pf = Path.Combine(FS.WinDir, "Prefetch");
        if (FS.CanRead(pf))
        {
            r.Report("Lendo o histórico de uso (Prefetch)…", true);
            foreach (var f in FS.List(pf).Where(n => n.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)))
            {
                var dash = f.LastIndexOf('-');
                if (dash <= 0) continue;
                var exe = f[..dash];
                if (FS.Modified(Path.Combine(pf, f)) is DateTime m) Note("prefetch:" + exe, m);
            }
        }
        return map;
    }

    public static List<Finding> Scan(int days, Reporter r)
    {
        var usage = UsageHistory(r);
        var o = new List<Finding>();
        var self = Path.GetDirectoryName(Environment.ProcessPath ?? "") ?? "";
        foreach (var p in Installed.Programs(refresh: true).GroupBy(p => p.Name).Select(g => g.First()))
        {
            if (p.SystemComponent || p.IsUpdate || string.IsNullOrEmpty(p.Uninstall)) continue;
            var lname = p.Name.ToLowerInvariant();
            var lpub = p.Publisher.ToLowerInvariant();
            if (skipName.Any(lname.Contains) || skipPublisher.Any(lpub.StartsWith)) continue;
            if (p.InstallDir == null || !Directory.Exists(p.InstallDir) || Installed.IsTooBroad(p.InstallDir)) continue;
            if (self.Length > 0 && FS.IsUnder(self + "\\", p.InstallDir)) continue;
            r.Report("Verificando " + p.Name + "…");

            List<string> exes;
            try
            {
                exes = Directory.EnumerateFiles(p.InstallDir, "*.exe", new EnumerationOptions
                {
                    RecurseSubdirectories = true, MaxRecursionDepth = 2, IgnoreInaccessible = true,
                }).Take(300).ToList();
            }
            catch { continue; }
            if (exes.Count == 0) continue;
            exes = exes.Where(e => !Path.GetFileName(e).StartsWith("unins", StringComparison.OrdinalIgnoreCase)
                                   && !Path.GetFileName(e).Contains("uninst", StringComparison.OrdinalIgnoreCase)).ToList();
            if (exes.Count == 0) continue;

            DateTime? last = null;
            foreach (var e in exes)
            {
                if (usage.TryGetValue(e, out var w) && (last == null || w > last)) last = w;
                if (usage.TryGetValue("prefetch:" + Path.GetFileName(e).ToUpperInvariant(), out var pw) && (last == null || pw > last)) last = pw;
            }
            var installed = p.InstallDate ?? FS.Created(p.InstallDir);
            string group, detail;
            if (last is DateTime l)
            {
                if (FS.DaysAgo(l) < days) continue;
                group = $"Sem uso há mais de {days} dias";
                detail = $"Último uso: {FS.Date(l)} ({FS.DaysAgo(l)} dias atrás)";
            }
            else
            {
                if (installed is DateTime i && FS.DaysAgo(i) < days) continue;
                group = "Nenhum uso registrado";
                detail = $"Instalado em {FS.Date(installed)}. O Windows não registrou nenhuma abertura — pode ser um programa que só roda em segundo plano.";
            }
            if (p.Publisher.Length > 0) detail += " • " + p.Publisher;
            if (p.Version.Length > 0) detail += " • versão " + p.Version;
            var size = p.EstimatedSize > 0 ? p.EstimatedSize : FS.Size(p.InstallDir);
            o.Add(new Finding
            {
                Group = group, Title = p.Name, Detail = detail, Path = p.InstallDir, Size = size, Severity = Severity.Info,
                Action = ActionKind.Uninstall, Command = p.Uninstall, RegKey = p.KeyPath,
            });
        }
        return o.OrderBy(f => f.Group.StartsWith("Sem uso") ? 0 : 1).ThenByDescending(f => f.Size).ToList();
    }
}
