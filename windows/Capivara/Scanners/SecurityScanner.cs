using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Capivara;

public static class SecurityScanner
{
    const string gProtections = "Proteções do Windows";
    const string gThreats = "Ameaças detectadas pelo Microsoft Defender";
    const string gStartup = "Itens de inicialização";
    const string gSpy = "Monitoramento e acesso remoto";
    const string gPrivacy = "Câmera, microfone e localização";
    const string gBrowser = "Extensões de navegador";
    const string gNetwork = "Rede";
    const string gCerts = "Certificados e gerenciamento";
    const string gHidden = "Executáveis em locais suspeitos";
    const string gApps = "Assinatura dos programas";

    public static List<Finding> Scan(Reporter r)
    {
        var o = new List<Finding>();
        r.Report("Verificando proteções do Windows…", true); Safe(o, Protections);
        r.Report("Lendo o histórico do Microsoft Defender…", true); Safe(o, Threats);
        r.Report("Analisando itens de inicialização…", true); Safe(o, StartupItems);
        r.Report("Procurando software espião e de acesso remoto…", true); Safe(o, SpyAndRemote);
        r.Report("Lendo uso de câmera, microfone e localização…", true); Safe(o, Privacy);
        r.Report("Analisando extensões de navegador…", true); Safe(o, BrowserExtensions);
        r.Report("Verificando rede…", true); Safe(o, Network);
        r.Report("Verificando certificados e gerenciamento…", true); Safe(o, CertsAndManagement);
        r.Report("Procurando executáveis escondidos…", true); Safe(o, () => HiddenExecutables(r));
        r.Report("Verificando assinaturas dos programas…", true); Safe(o, () => AppSignatures(r));
        return o;
    }

    static void Safe(List<Finding> o, Func<List<Finding>> part)
    {
        try { o.AddRange(part()); } catch { }
    }

    static List<ManagementBaseObject> Wmi(string scope, string query)
    {
        try
        {
            using var s = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(query));
            s.Options.Timeout = TimeSpan.FromSeconds(20);
            return s.Get().Cast<ManagementBaseObject>().ToList();
        }
        catch { return new(); }
    }

    static T? Prop<T>(ManagementBaseObject o, string name)
    {
        try { return o[name] is T v ? v : default; }
        catch { return default; }
    }

    static DateTime? CimDate(object? v)
    {
        try { return v is string s && s.Length > 0 ? ManagementDateTimeConverter.ToDateTime(s) : null; }
        catch { return null; }
    }

    // ---- Proteções ---------------------------------------------------------------------------

    static Finding Prot(string title, bool ok, string okText, string badText, Severity bad, string url) => new()
    {
        Group = gProtections, Title = title, Detail = ok ? okText : badText, Severity = ok ? Severity.Ok : bad,
        Action = ok ? ActionKind.None : ActionKind.OpenUrl, Url = ok ? null : url,
    };

    static List<Finding> Protections()
    {
        var o = new List<Finding>();

        // Antivírus
        var mp = Wmi(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpComputerStatus").FirstOrDefault();
        var others = Wmi(@"root\SecurityCenter2", "SELECT * FROM AntiVirusProduct")
            .Select(a => (name: Prop<string>(a, "displayName") ?? "?", state: Convert.ToInt64(a["productState"] ?? 0L)))
            .Where(a => !a.name.Contains("Defender", StringComparison.OrdinalIgnoreCase) && ((a.state >> 12) & 0xF) == 1)
            .ToList();
        bool rtp = mp != null && Prop<bool>(mp, "RealTimeProtectionEnabled");
        if (rtp)
        {
            o.Add(Prot("Microsoft Defender", true, "Proteção em tempo real ligada.", "", Severity.High, ""));
            if (CimDate(mp!["AntivirusSignatureLastUpdated"]) is DateTime upd && FS.DaysAgo(upd) > 7)
                o.Add(Prot("Definições de vírus", false, "", $"Desatualizadas: última atualização em {FS.Date(upd)}.", Severity.Medium, "windowsdefender://threatsettings"));
            if (!Prop<bool>(mp, "IsTamperProtected"))
                o.Add(Prot("Proteção contra adulterações", false, "", "Desligada: programas podem desativar o Defender sem você saber.", Severity.Low, "windowsdefender://threatsettings"));
        }
        else if (others.Count > 0)
            o.Add(Prot("Antivírus", true, $"{string.Join(", ", others.Select(a => a.name))} ativo.", "", Severity.High, ""));
        else if (mp != null)
            o.Add(Prot("Microsoft Defender", false, "", "A proteção em tempo real está DESLIGADA e nenhum outro antivírus está ativo.", Severity.High, "windowsdefender://threatsettings"));

        // Exclusões do Defender (malware costuma se excluir da análise)
        var pref = Wmi(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpPreference").FirstOrDefault();
        if (pref != null)
        {
            var ex = new List<string>();
            foreach (var key in new[] { "ExclusionPath", "ExclusionProcess", "ExclusionExtension" })
                if (pref[key] is string[] arr) ex.AddRange(arr.Where(s => !s.StartsWith("N/A", StringComparison.OrdinalIgnoreCase)));
            if (ex.Count > 0)
                o.Add(new Finding
                {
                    Group = gProtections, Title = "Exclusões no Microsoft Defender", Severity = Severity.Medium,
                    Detail = "O Defender não analisa: " + string.Join(", ", ex.Take(10)) + (ex.Count > 10 ? "…" : "") + ". Confira se foi você quem adicionou.",
                    Action = ActionKind.OpenUrl, Url = "windowsdefender://threatsettings",
                });
        }

        // Firewall
        var off = new List<string>();
        foreach (var (prof, label) in new[] { ("DomainProfile", "domínio"), ("StandardProfile", "particular"), ("PublicProfile", "pública") })
        {
            using var k = Reg.Open(@"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\" + prof);
            using var pol = Reg.Open(@"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\" + prof);
            var v = Reg.Num(pol, "EnableFirewall") ?? Reg.Num(k, "EnableFirewall");
            if (v == 0) off.Add(label);
        }
        var otherFw = Wmi(@"root\SecurityCenter2", "SELECT * FROM FirewallProduct")
            .Where(a => ((Convert.ToInt64(a["productState"] ?? 0L) >> 12) & 0xF) == 1).Select(a => Prop<string>(a, "displayName")).ToList();
        if (off.Count == 0 || otherFw.Count > 0)
            o.Add(Prot("Firewall", true, otherFw.Count > 0 ? $"{string.Join(", ", otherFw)} ativo." : "Ligado em todas as redes.", "", Severity.Medium, ""));
        else
            o.Add(Prot("Firewall", false, "", "Desligado na rede " + string.Join(", ", off) + ".", off.Contains("pública") ? Severity.High : Severity.Medium, "windowsdefender://network"));

        // UAC
        using (var sys = Reg.Open(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"))
        {
            var lua = Reg.Num(sys, "EnableLUA");
            var consent = Reg.Num(sys, "ConsentPromptBehaviorAdmin");
            if (lua == 0)
                o.Add(Prot("Controle de Conta de Usuário (UAC)", false, "", "Desligado: qualquer programa roda com poder total sem pedir permissão.", Severity.High, "ms-settings:troubleshoot"));
            else if (consent == 0)
                o.Add(Prot("Controle de Conta de Usuário (UAC)", false, "", "Configurado para elevar sem perguntar.", Severity.Medium, "ms-settings:troubleshoot"));
            else
                o.Add(Prot("Controle de Conta de Usuário (UAC)", true, "Ligado: pede confirmação antes de mudanças no sistema.", "", Severity.High, ""));
        }

        // SmartScreen
        using (var ex = Reg.Open(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"))
        using (var pol = Reg.Open(@"HKLM\SOFTWARE\Policies\Microsoft\Windows\System"))
        {
            bool offSs = string.Equals(Reg.Str(ex, "SmartScreenEnabled"), "Off", StringComparison.OrdinalIgnoreCase) || Reg.Num(pol, "EnableSmartScreen") == 0;
            o.Add(Prot("SmartScreen", !offSs, "Ligado: avisa antes de abrir programas desconhecidos baixados da internet.",
                       "Desligado: programas baixados abrem sem nenhum aviso.", Severity.Medium, "windowsdefender://appbrowser"));
        }

        // Inicialização segura
        using (var sb = Reg.Open(@"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State"))
        {
            var v = Reg.Num(sb, "UEFISecureBootEnabled");
            if (v != null)
                o.Add(Prot("Inicialização Segura (Secure Boot)", v == 1, "Ligada: só carrega sistemas assinados na inicialização.",
                           "Desligada: o computador aceita carregar código não assinado antes do Windows.", Severity.Low, "ms-settings:recovery"));
        }

        // BitLocker
        var drive = (Path.GetPathRoot(FS.WinDir) ?? "C:\\").TrimEnd('\\');
        switch (Com.BitLockerState(drive))
        {
            case 1 or 3 or 6: o.Add(Prot("Criptografia do disco (BitLocker)", true, $"Disco {drive} criptografado.", "", Severity.Low, "")); break;
            case 2: o.Add(Prot("Criptografia do disco (BitLocker)", false, "", $"Disco {drive} sem criptografia: quem pegar o computador lê os arquivos.", Severity.Low, "ms-settings:deviceencryption")); break;
            case 5: o.Add(Prot("Criptografia do disco (BitLocker)", false, "", $"Proteção suspensa no disco {drive}.", Severity.Medium, "ms-settings:deviceencryption")); break;
        }

        // Área de Trabalho Remota
        using (var ts = Reg.Open(@"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server"))
        {
            var deny = Reg.Num(ts, "fDenyTSConnections");
            if (deny != null)
                o.Add(Prot("Área de Trabalho Remota", deny == 1, "Desligada.", "Ligada: este computador aceita conexões remotas.", Severity.Medium, "ms-settings:remotedesktop"));
        }

        // Atualizações pausadas
        using (var ux = Reg.Open(@"HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"))
        {
            var until = Reg.Str(ux, "PauseUpdatesExpiryTime");
            if (until != null && DateTime.TryParse(until, null, System.Globalization.DateTimeStyles.RoundtripKind, out var d) && d > DateTime.Now)
                o.Add(Prot("Windows Update", false, "", $"Atualizações pausadas até {FS.Date(d)}.", Severity.Low, "ms-settings:windowsupdate"));
        }
        return o;
    }

    static List<Finding> Threats()
    {
        var o = new List<Finding>();
        var names = Wmi(@"root\Microsoft\Windows\Defender", "SELECT ThreatID, ThreatName, IsActive FROM MSFT_MpThreat")
            .GroupBy(t => Convert.ToInt64(t["ThreatID"] ?? 0L))
            .ToDictionary(g => g.Key, g => (name: Prop<string>(g.First(), "ThreatName") ?? "?", active: Prop<bool>(g.First(), "IsActive")));
        foreach (var d in Wmi(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpThreatDetection"))
        {
            var id = Convert.ToInt64(d["ThreatID"] ?? 0L);
            var when = CimDate(d["InitialDetectionTime"]);
            if (when is DateTime w && FS.DaysAgo(w) > 180) continue;
            var info = names.TryGetValue(id, out var n) ? n : (name: "Ameaça " + id, active: false);
            var res = (d["Resources"] as string[] ?? Array.Empty<string>()).Select(x => Regex.Replace(x, @"^\w+:_", ""));
            o.Add(new Finding
            {
                Group = gThreats, Title = info.name, Severity = info.active ? Severity.High : Severity.Info,
                Detail = (info.active ? "AINDA ATIVA • " : "Já tratada pelo Defender • ") + $"detectada em {FS.DateTimeText(when)} • " + string.Join(", ", res.Take(3)),
                Action = ActionKind.OpenUrl, Url = "windowsdefender://threat",
            });
        }
        return o;
    }

    // ---- Inicialização -----------------------------------------------------------------------

    static List<Finding> StartupItems()
    {
        var o = new List<Finding>();
        foreach (var item in Startup.All())
        {
            if (item.Exe != null && Heuristics.IsMissing(item.Exe)) continue; // quebrado: aparece em Resíduos
            var sign = Sign.Check(item.Exe);
            var danger = Heuristics.DangerousCommand(item.Command);
            if (sign.IsMicrosoft && danger == null) continue;
            var sev = Severity.Info;
            var reasons = new List<string>();
            void Raise(Severity s, string why) { if (s > sev) sev = s; reasons.Add(why); }

            if (danger != null) Raise(Severity.High, danger);
            var loc = item.Exe != null ? Heuristics.SuspiciousLocation(item.Exe) : null;
            switch (sign.Kind)
            {
                case SignKind.Unsigned: Raise(loc != null ? Severity.High : Severity.Medium, "sem assinatura digital"); break;
                case SignKind.Invalid: Raise(Severity.High, "assinatura inválida"); break;
                case SignKind.Untrusted: Raise(Severity.Medium, "assinatura não confiável"); break;
            }
            if (loc != null) Raise(sign.Trusted ? Severity.Low : Severity.High, loc);
            if (item.Exe != null && Heuristics.Masquerade(item.Exe) is string m) Raise(Severity.High, m);
            var hay = item.Name + " " + (item.Exe ?? "");
            if (Heuristics.Match(hay, Heuristics.Spyware) is string s) Raise(Severity.High, $"software de monitoramento/espionagem ({s})");
            if (Heuristics.Match(hay, Heuristics.Malware) is string mw) Raise(Severity.High, $"nome associado a malware ({mw})");
            if (Heuristics.Match(hay, Heuristics.RemoteAccess) is string ra) Raise(Severity.Medium, $"acesso remoto ({ra})");
            if (!item.Enabled && sev > Severity.Low) sev = Severity.Low;

            var detail = $"{item.Where}{(item.Enabled ? "" : " (desativado)")} • {sign.Text} • {Trim(item.Command, 160)}";
            if (reasons.Count > 0) detail += " • ⚠ " + string.Join("; ", reasons);
            o.Add(new Finding
            {
                Group = gStartup, Title = item.Name, Detail = detail, Path = item.FilePath ?? item.Exe, Severity = sev,
                Action = ActionKind.DisableStartup, Startup = item.Kind, RegKey = item.RegKey, RegValue = item.RegValue,
                TaskPath = item.TaskPath, ServiceName = item.ServiceName,
            });
            if (item.Kind == StartupKind.StartupFolder) o[^1].Path = item.FilePath;
        }
        return o.OrderByDescending(f => f.Severity).ThenBy(f => f.Title).ToList();
    }

    static string Trim(string s, int max) => s.Length <= max ? s : s[..max] + "…";

    // ---- Espiões e acesso remoto ------------------------------------------------------------

    static List<Finding> SpyAndRemote()
    {
        var o = new List<Finding>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Installed.Programs())
        {
            var hay = p.Name + " " + p.Publisher + " " + (p.InstallDir ?? "");
            Finding? f = null;
            if (Heuristics.Match(hay, Heuristics.Spyware) is string s)
                f = new Finding { Severity = Severity.High, Detail = $"Software de monitoramento/espionagem ({s}). Se não foi você quem instalou, remova." };
            else if (Heuristics.Match(hay, Heuristics.Malware) is string m)
                f = new Finding { Severity = Severity.High, Detail = $"Nome associado a malware/adware ({m})." };
            else if (Heuristics.Match(hay, Heuristics.RemoteAccess) is string ra)
                f = new Finding { Severity = Severity.Low, Detail = $"Programa de acesso remoto ({ra}). Quem tiver a senha/ID pode controlar este computador." };
            if (f == null || !seen.Add(p.Name)) continue;
            f.Group = gSpy;
            f.Title = p.Name;
            f.Detail += (p.Publisher.Length > 0 ? " • " + p.Publisher : "") + (p.InstallDate != null ? " • instalado em " + FS.Date(p.InstallDate) : "");
            f.Path = p.InstallDir;
            if (!string.IsNullOrEmpty(p.Uninstall)) { f.Action = ActionKind.Uninstall; f.Command = p.Uninstall; f.RegKey = p.KeyPath; }
            o.Add(f);
        }
        return o;
    }

    // ---- Privacidade -------------------------------------------------------------------------

    static List<Finding> Privacy()
    {
        var o = new List<Finding>();
        foreach (var (cap, label, url) in new[]
                 {
                     ("webcam", "Câmera", "ms-settings:privacy-webcam"),
                     ("microphone", "Microfone", "ms-settings:privacy-microphone"),
                     ("location", "Localização", "ms-settings:privacy-location"),
                 })
        {
            var root = @"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\" + cap;
            using var k = Reg.Open(root);
            if (k == null) continue;
            void Add(string name, string? exe, Microsoft.Win32.RegistryKey sub)
            {
                var start = Reg.Num(sub, "LastUsedTimeStart") ?? 0;
                var stop = Reg.Num(sub, "LastUsedTimeStop") ?? 0;
                if (start <= 0) return;
                DateTime when;
                try { when = DateTime.FromFileTime(start); } catch { return; }
                bool now = stop == 0 || stop < start;
                var sign = exe != null ? Sign.Check(exe) : new SignInfo(SignKind.Signed, "Microsoft Store");
                var sev = now ? Severity.Medium : sign.Trusted ? Severity.Info : Severity.Medium;
                if (FS.DaysAgo(when) > 90 && !now) return;
                o.Add(new Finding
                {
                    Group = gPrivacy, Title = $"{name} — {label}", Path = exe, Severity = sev,
                    Detail = (now ? $"USANDO {label.ToUpperInvariant()} AGORA • " : $"Último uso: {FS.DateTimeText(when)} • ") + sign.Text,
                    Action = ActionKind.OpenUrl, Url = url,
                });
            }
            using (var np = k.OpenSubKey("NonPackaged"))
            {
                foreach (var sub in Reg.SubKeys(np))
                {
                    using var s = np!.OpenSubKey(sub);
                    if (s == null) continue;
                    var exe = sub.Replace('#', '\\');
                    Add(Path.GetFileNameWithoutExtension(exe), exe, s);
                }
            }
            foreach (var sub in Reg.SubKeys(k).Where(x => x != "NonPackaged"))
            {
                using var s = k.OpenSubKey(sub);
                if (s == null) continue;
                var name = sub.Split('_')[0];
                name = name.Contains('.') ? name[(name.LastIndexOf('.') + 1)..] : name;
                Add(name, null, s);
            }
            if (string.Equals(Reg.Str(k, "Value"), "Deny", StringComparison.OrdinalIgnoreCase))
                o.Add(new Finding { Group = gPrivacy, Title = $"{label}: bloqueado para todos os apps", Severity = Severity.Ok, Detail = "Nenhum app pode usar." });
        }
        return o.OrderByDescending(f => f.Severity).ToList();
    }

    // ---- Extensões de navegador ----------------------------------------------------------------

    static readonly string[] allSites = { "<all_urls>", "*://*/*", "http://*/*", "https://*/*" };
    static readonly string[] sensitive = { "webRequest", "webRequestBlocking", "cookies", "debugger", "nativeMessaging", "proxy", "clipboardRead", "history", "scripting", "declarativeNetRequest", "management" };

    static List<Finding> BrowserExtensions()
    {
        var o = new List<Finding>();
        var forced = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pol in new[] { @"HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist", @"HKCU\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
                                     @"HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist", @"HKCU\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist",
                                     @"HKLM\SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist" })
        {
            using var k = Reg.Open(pol);
            foreach (var v in Reg.Values(k)) if (Reg.Str(k, v) is string s) forced.Add(s.Split(';')[0]);
        }

        var browsers = new (string name, string root)[]
        {
            ("Chrome", Path.Combine(FS.LocalAppData, @"Google\Chrome\User Data")),
            ("Edge", Path.Combine(FS.LocalAppData, @"Microsoft\Edge\User Data")),
            ("Brave", Path.Combine(FS.LocalAppData, @"BraveSoftware\Brave-Browser\User Data")),
            ("Vivaldi", Path.Combine(FS.LocalAppData, @"Vivaldi\User Data")),
            ("Opera", Path.Combine(FS.AppData, @"Opera Software\Opera Stable")),
        };
        foreach (var (browser, root) in browsers)
        {
            if (!Directory.Exists(root)) continue;
            var profiles = FS.Dirs(root).Where(p => p == "Default" || p.StartsWith("Profile ")).ToList();
            if (File.Exists(Path.Combine(root, "Preferences"))) profiles.Add("");
            foreach (var profile in profiles)
            {
                var extRoot = Path.Combine(root, profile, "Extensions");
                foreach (var id in FS.Dirs(extRoot))
                {
                    var version = FS.Dirs(Path.Combine(extRoot, id)).LastOrDefault();
                    if (version == null) continue;
                    var dir = Path.Combine(extRoot, id, version);
                    try
                    {
                        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "manifest.json")));
                        var m = doc.RootElement;
                        var name = Localize(dir, m, m.TryGetProperty("name", out var n) ? n.GetString() ?? id : id);
                        var perms = new List<string>();
                        foreach (var key in new[] { "permissions", "host_permissions", "optional_permissions" })
                            if (m.TryGetProperty(key, out var arr) && arr.ValueKind == JsonValueKind.Array)
                                perms.AddRange(arr.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!));
                        if (m.TryGetProperty("content_scripts", out var cs) && cs.ValueKind == JsonValueKind.Array)
                            foreach (var c in cs.EnumerateArray())
                                if (c.TryGetProperty("matches", out var mt) && mt.ValueKind == JsonValueKind.Array)
                                    perms.AddRange(mt.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!));
                        bool all = perms.Any(p => allSites.Contains(p));
                        var sens = perms.Where(p => sensitive.Contains(p)).Distinct().ToList();
                        var sev = all && sens.Count > 0 ? Severity.Medium : all ? Severity.Low : Severity.Info;
                        var detail = $"{browser}{(profile.Length > 0 && profile != "Default" ? " (" + profile + ")" : "")} • ";
                        detail += all ? "lê e altera TODOS os sites que você abre" : "acesso limitado";
                        if (sens.Count > 0) detail += " • permissões sensíveis: " + string.Join(", ", sens);
                        if (forced.Contains(id)) { sev = Severity.Medium; detail += " • instalada por política (não dá para remover pelo navegador) — comum em adware"; }
                        o.Add(new Finding { Group = gBrowser, Title = name, Detail = detail, Path = dir, Severity = sev });
                    }
                    catch { }
                }
            }
        }

        // Firefox
        var ff = Path.Combine(FS.AppData, @"Mozilla\Firefox\Profiles");
        foreach (var profile in FS.Dirs(ff))
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(ff, profile, "extensions.json")));
                foreach (var a in doc.RootElement.GetProperty("addons").EnumerateArray())
                {
                    if (a.GetProperty("type").GetString() != "extension") continue;
                    if (a.TryGetProperty("location", out var loc) && loc.GetString() != "app-profile") continue;
                    var name = a.TryGetProperty("defaultLocale", out var dl) && dl.TryGetProperty("name", out var nm) ? nm.GetString() ?? "?" : "?";
                    bool all = false;
                    if (a.TryGetProperty("userPermissions", out var up) && up.ValueKind == JsonValueKind.Object
                        && up.TryGetProperty("origins", out var orig) && orig.ValueKind == JsonValueKind.Array)
                        all = orig.EnumerateArray().Any(e => allSites.Contains(e.GetString()));
                    o.Add(new Finding
                    {
                        Group = gBrowser, Title = name, Severity = all ? Severity.Low : Severity.Info,
                        Detail = "Firefox • " + (all ? "lê e altera TODOS os sites que você abre" : "acesso limitado"),
                    });
                }
            }
            catch { }
        }
        return o.OrderByDescending(f => f.Severity).ThenBy(f => f.Title).ToList();
    }

    static string Localize(string dir, JsonElement manifest, string value)
    {
        if (!value.StartsWith("__MSG_")) return value;
        var key = value[6..].TrimEnd('_');
        var locales = new List<string>();
        if (manifest.TryGetProperty("default_locale", out var dl) && dl.GetString() is string d) locales.Add(d);
        locales.AddRange(new[] { "pt_BR", "pt", "en", "en_US" });
        foreach (var loc in locales)
        {
            try
            {
                var file = Path.Combine(dir, "_locales", loc, "messages.json");
                if (!File.Exists(file)) continue;
                using var doc = JsonDocument.Parse(File.ReadAllText(file));
                foreach (var p in doc.RootElement.EnumerateObject())
                    if (p.Name.Equals(key, StringComparison.OrdinalIgnoreCase) && p.Value.TryGetProperty("message", out var msg))
                        return msg.GetString() ?? value;
            }
            catch { }
        }
        return value;
    }

    // ---- Rede --------------------------------------------------------------------------------

    static List<Finding> Network()
    {
        var o = new List<Finding>();
        using (var k = Reg.Open(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
        {
            var enabled = Reg.Num(k, "ProxyEnable") == 1;
            var server = Reg.Str(k, "ProxyServer");
            var pac = Reg.Str(k, "AutoConfigURL");
            if (enabled && !string.IsNullOrEmpty(server))
                o.Add(new Finding
                {
                    Group = gNetwork, Title = "Proxy de internet", Severity = Severity.Medium, Action = ActionKind.OpenUrl, Url = "ms-settings:network-proxy",
                    Detail = $"Todo o tráfego passa por {server}. Se não for da sua empresa, pode ser alguém interceptando sua navegação.",
                });
            if (!string.IsNullOrEmpty(pac))
                o.Add(new Finding
                {
                    Group = gNetwork, Title = "Configuração automática de proxy", Severity = Severity.Medium, Action = ActionKind.OpenUrl, Url = "ms-settings:network-proxy",
                    Detail = $"Script de proxy: {pac}. Confira se é da sua empresa.",
                });
            if (!enabled && string.IsNullOrEmpty(pac))
                o.Add(new Finding { Group = gNetwork, Title = "Proxy de internet", Severity = Severity.Ok, Detail = "Nenhum proxy configurado." });
        }

        var dns = new HashSet<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
                foreach (var a in ni.GetIPProperties().DnsAddresses)
                    if (!IPAddress.IsLoopback(a) && !a.IsIPv6SiteLocal && !a.ToString().StartsWith("fec0")) dns.Add(a.ToString());
        }
        catch { }
        if (dns.Count > 0)
            o.Add(new Finding
            {
                Group = gNetwork, Title = "Servidores DNS em uso", Severity = Severity.Info,
                Detail = string.Join(", ", dns.Take(8)) + " — confira se são os do seu provedor/roteador ou de um serviço que você escolheu.",
            });

        var hosts = Path.Combine(FS.System32, @"drivers\etc\hosts");
        try
        {
            var lines = File.ReadAllLines(hosts).Select(l => l.Split('#')[0].Trim()).Where(l => l.Length > 0)
                .Where(l => !Regex.IsMatch(l, @"^(127\.0\.0\.1|::1|0\.0\.0\.0)\s+localhost\b", RegexOptions.IgnoreCase)).ToList();
            if (lines.Count > 0)
            {
                bool redirects = lines.Any(l => !l.StartsWith("0.0.0.0") && !l.StartsWith("127.") && !l.StartsWith("::"));
                o.Add(new Finding
                {
                    Group = gNetwork, Title = "Entradas personalizadas no arquivo hosts", Path = hosts,
                    Severity = redirects ? Severity.Medium : Severity.Info,
                    Detail = $"{lines.Count} entradas" + (redirects ? " que REDIRECIONAM sites para outros endereços" : " (bloqueios)") + ": " + string.Join(" | ", lines.Take(4)),
                });
            }
        }
        catch { }
        return o;
    }

    // ---- Certificados e gerenciamento ----------------------------------------------------------

    static readonly string[] knownCAs =
    {
        "microsoft", "digicert", "verisign", "thawte", "globalsign", "sectigo", "comodo", "usertrust", "entrust", "godaddy",
        "go daddy", "starfield", "isrg", "baltimore", "quovadis", "certum", "identrust", "amazon", "google trust", "symantec",
        "equifax", "addtrust", "ssl.com", "actalis", "buypass", "t-telesec", "d-trust", "harica", "icp-brasil", "autoridade certificadora",
        "serpro", "certisign", "valid", "soluti", "class 3 public", "hotspot 2.0", "certification authority of wosign", "secom",
        "e-tugra", "telia", "swisssign", "geotrust", "networksolutions", "network solutions", "xramp", "affirmtrust", "trustwave",
        "securetrust", "cybertrust", "gte", "dst root", "atos", "certigna", "firmaprofesional", "izenpe", "naver", "emsign", "ac raiz",
        "nist", "certainly", "hongkong post", "twca", "chunghwa", "acc raiz", "accv", "anf", "camerfirma", "netlock", "microsec", "tuntrust",
    };

    static List<Finding> CertsAndManagement()
    {
        var o = new List<Finding>();
        foreach (var (store, label) in new[]
                 {
                     (@"HKCU\Software\Microsoft\SystemCertificates\Root\Certificates", "adicionado pelo usuário"),
                     (@"HKLM\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates", "do computador"),
                 })
        {
            using var k = Reg.Open(store);
            bool user = store.StartsWith("HKCU");
            foreach (var thumb in Reg.SubKeys(k))
            {
                using var c = k!.OpenSubKey(thumb);
                var cert = ParseBlob(Reg.Bin(c, "Blob"));
                if (cert == null) continue;
                var name = Sign.NameFromSubject(cert.Subject);
                var lower = cert.Subject.ToLowerInvariant();
                if (!user && knownCAs.Any(lower.Contains)) continue;
                o.Add(new Finding
                {
                    Group = gCerts, Title = "Certificado raiz confiável: " + name, Severity = user ? Severity.Medium : Severity.Low,
                    Detail = $"Certificado raiz {label}, válido até {FS.Date(cert.NotAfter)}. Um certificado raiz desconhecido permite interceptar conexões seguras (HTTPS). Confira se é da sua empresa ou de um programa que você conhece.",
                });
            }
        }

        using (var en = Reg.Open(@"HKLM\SOFTWARE\Microsoft\Enrollments"))
        {
            foreach (var g in Reg.SubKeys(en))
            {
                using var e = en!.OpenSubKey(g);
                var provider = Reg.Str(e, "ProviderID");
                var upn = Reg.Str(e, "UPN");
                if (string.IsNullOrEmpty(provider) || string.IsNullOrEmpty(upn)) continue;
                o.Add(new Finding
                {
                    Group = gCerts, Title = "Computador gerenciado (MDM)", Severity = Severity.Info, Action = ActionKind.OpenUrl, Url = "ms-settings:workplace",
                    Detail = $"Registrado em {provider} pela conta {upn}. A organização pode instalar apps e aplicar regras.",
                });
            }
        }
        return o;
    }

    /// O valor "Blob" guarda propriedades serializadas; a de id 32 é o certificado em DER.
    static X509Certificate2? ParseBlob(byte[]? blob)
    {
        if (blob == null) return null;
        int i = 0;
        while (i + 12 <= blob.Length)
        {
            int id = BitConverter.ToInt32(blob, i);
            int len = BitConverter.ToInt32(blob, i + 8);
            if (len < 0 || i + 12 + len > blob.Length) return null;
            if (id == 32)
            {
                try { return X509CertificateLoader.LoadCertificate(blob.AsSpan(i + 12, len)); }
                catch { return null; }
            }
            i += 12 + len;
        }
        return null;
    }

    // ---- Executáveis escondidos ----------------------------------------------------------------

    static readonly HashSet<string> exeExt = new(StringComparer.OrdinalIgnoreCase) { ".exe", ".scr", ".com", ".pif" };
    static readonly HashSet<string> scriptExt = new(StringComparer.OrdinalIgnoreCase) { ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".bat", ".cmd" };

    static List<Finding> HiddenExecutables(Reporter r)
    {
        var o = new List<Finding>();
        var places = new (string dir, int depth)[]
        {
            (FS.AppData, 0), (FS.LocalAppData, 0), (FS.LocalLow, 0), (FS.ProgramData, 0), (FS.Home, 0),
            (FS.Public, 2), (FS.Temp, 1), (Path.Combine(FS.WinDir, "Temp"), 1),
        };
        foreach (var (dir, depth) in places)
        {
            r.Report("Verificando " + dir + "…");
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(dir, "*", new System.IO.EnumerationOptions
                {
                    RecurseSubdirectories = depth > 0, MaxRecursionDepth = depth, IgnoreInaccessible = true, AttributesToSkip = 0,
                }).Take(5000).ToList();
            }
            catch { continue; }
            foreach (var f in files)
            {
                var ext = Path.GetExtension(f);
                bool exe = exeExt.Contains(ext), script = scriptExt.Contains(ext);
                if (!exe && !script) continue;
                if (dir == FS.Temp && FS.Modified(f) is DateTime m && FS.DaysAgo(m) < 1) continue; // instaladores em andamento
                var sign = exe ? Sign.Check(f) : new SignInfo(SignKind.Unsigned, "");
                if (exe && sign.Trusted) continue;
                bool hidden = false;
                try { hidden = File.GetAttributes(f).HasFlag(FileAttributes.Hidden); } catch { }
                var sev = exe ? (hidden ? Severity.High : Severity.Medium) : (hidden ? Severity.Medium : Severity.Low);
                o.Add(new Finding
                {
                    Group = gHidden, Title = Path.GetFileName(f), Path = f, Size = FS.Size(f), Severity = sev, Action = ActionKind.Trash,
                    Detail = (exe ? "Executável " : "Script ") + (hidden ? "OCULTO " : "") + $"solto em {dir} • {sign.Text} • modificado em {FS.Date(FS.Modified(f))}",
                });
            }
        }
        return o.OrderByDescending(f => f.Severity).ToList();
    }

    // ---- Assinatura dos programas instalados ---------------------------------------------------

    static List<Finding> AppSignatures(Reporter r)
    {
        var o = new List<Finding>();
        foreach (var p in Installed.Programs().Where(p => p.MainExe != null && File.Exists(p.MainExe)).GroupBy(p => p.MainExe!.ToLowerInvariant()).Select(g => g.First()))
        {
            r.Report("Assinatura: " + p.Name);
            var s = Sign.Check(p.MainExe);
            if (s.Kind == SignKind.Invalid)
                o.Add(new Finding
                {
                    Group = gApps, Title = p.Name, Path = p.MainExe, Severity = Severity.High,
                    Detail = "Assinatura digital INVÁLIDA: o programa foi alterado depois de assinado (ou o certificado foi revogado). Reinstale a partir do site oficial.",
                });
            else if (s.Kind == SignKind.Untrusted)
                o.Add(new Finding
                {
                    Group = gApps, Title = p.Name, Path = p.MainExe, Severity = Severity.Low,
                    Detail = "Assinado com um certificado que o Windows não reconhece (" + s.Signer + ").",
                });
        }
        return o;
    }
}
