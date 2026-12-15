using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Capivara;

public static class LeftoverScanner
{
    /// Pastas de AppData/ProgramData que pertencem ao próprio Windows ou a componentes comuns.
    static readonly HashSet<string> systemNames = new[]
    {
        "Microsoft", "Packages", "Temp", "Programs", "Comms", "ConnectedDevicesPlatform", "D3DSCache", "PlaceholderTileLogoFolder",
        "Publishers", "VirtualStore", "CrashDumps", "Diagnostics", "ElevatedDiagnostics", "PeerDistRepub", "IconCache",
        "History", "Microsoft_Corporation", "Windows", "WindowsApps", "Package Cache", "Application Data", "Desktop",
        "Documents", "Start Menu", "Templates", "USOShared", "USOPrivate", "SoftwareDistribution", "regid.1991-06.com.microsoft",
        "ssh", "Sun", "Java", "Intel", "NVIDIA", "NVIDIA Corporation", "AMD", "ATI", "Realtek", "Dolby", "Waves", "Synaptics",
        "Elan", "Conexant", "Qualcomm", "MediaTek", "Killer Networking", "Dell", "HP", "Lenovo", "ASUS", "Acer", "MSI",
        "Adobe", "Apple", "Apple Computer", "Google", "Mozilla", "Opera Software", "Capivara", "Downloaded Installations",
        "Microsoft Help", "MicrosoftEdge", "OneDrive", "Skype", "Teams", "Intel Corporation", "Package Store", "regid.*",
        "SquirrelTemp", "pip", "npm-cache", "npm", "NuGet", "Yarn", "pnpm", "go-build", "fontconfig", "Mozilla Firefox",
        "Default", "Default User", "All Users", "Public", "Containers", "Device Stage", "DeviceSync", "DiagTrack",
        "DMWinRTBridge", "Packages Cache", "ProvisioningData", "regid.1995-08.com.techsmith", "Ssh", "WindowsHolographicDevices",
        "UserSettings", "Battle.net", "Origin", "Riot Games", "EpicGamesLauncher", "Steam",
    }.Select(FS.Normalize).ToHashSet();

    static bool IsSystem(string name)
    {
        if (name.StartsWith('.') || name.StartsWith('{') || name.StartsWith("regid.", StringComparison.OrdinalIgnoreCase)) return true;
        if (name.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase)) return true;
        return systemNames.Contains(FS.Normalize(name));
    }

    public static List<Finding> Scan(Reporter r)
    {
        var known = new KnownNames(r);
        var o = new List<Finding>();
        var cutoff = DateTime.Now.AddDays(-30);

        void Check(string dir, string group, bool admin)
        {
            r.Report("Verificando " + dir + "…", true);
            foreach (var name in FS.Dirs(dir))
            {
                if (IsSystem(name) || known.IsKnown(name)) continue;
                var p = Path.Combine(dir, name);
                var newest = FS.NewestTopLevel(p);
                if (newest is DateTime n && n > cutoff) continue; // algo ainda escreve aqui
                r.Report("Medindo " + name + "…");
                var s = FS.Size(p);
                o.Add(new Finding
                {
                    Group = group, Title = name, Path = p, Size = s, Severity = Severity.Low, Action = ActionKind.Trash,
                    Detail = $"Nenhum programa instalado corresponde a esta pasta. Última alteração: {FS.Date(newest)}. Resíduo possível (confira o nome)."
                             + (admin && !Elevation.IsAdmin ? " Pode pedir administrador." : ""),
                });
            }
        }

        Check(FS.AppData, @"Dados de programas removidos (AppData\Roaming)", false);
        Check(FS.LocalAppData, @"Dados de programas removidos (AppData\Local)", false);
        Check(FS.LocalLow, @"Dados de programas removidos (AppData\LocalLow)", false);
        Check(FS.ProgramData, "Dados de programas removidos (ProgramData)", true);

        // Apps da Microsoft Store já removidos
        r.Report("Verificando dados de apps da Microsoft Store…", true);
        var families = Installed.AppxFamilies();
        if (families.Count > 0)
        {
            var pk = Path.Combine(FS.LocalAppData, "Packages");
            foreach (var fam in FS.Dirs(pk))
            {
                if (families.Contains(fam) || !fam.Contains('_')) continue;
                var p = Path.Combine(pk, fam);
                if (FS.NewestTopLevel(p) is DateTime n && n > cutoff) continue;
                o.Add(new Finding
                {
                    Group = "Dados de apps da Microsoft Store removidos", Title = fam.Split('_')[0], Path = p, Size = FS.Size(p),
                    Severity = Severity.Low, Action = ActionKind.Trash,
                    Detail = $"O app ({fam}) não está mais instalado para o seu usuário. Resíduo provável.",
                });
            }
        }

        // Atalhos quebrados no menu Iniciar e na Área de Trabalho
        r.Report("Verificando atalhos…", true);
        foreach (var lnk in Com.Lnks(FS.StartMenuUser).Concat(Com.Lnks(FS.StartMenuCommon)).Concat(Com.Lnks(FS.Desktop, 0))
                               .Concat(Com.Lnks(Path.Combine(FS.Public, "Desktop"), 0)))
        {
            var s = Com.Shortcut(lnk);
            if (s == null || s.Value.target.Length == 0) continue;
            var target = s.Value.target;
            if (target.StartsWith("http", StringComparison.OrdinalIgnoreCase) || !Heuristics.IsMissing(target)) continue;
            o.Add(new Finding
            {
                Group = "Atalhos quebrados", Title = Path.GetFileNameWithoutExtension(lnk), Path = lnk, Severity = Severity.Low,
                Action = ActionKind.Trash, Preselected = true,
                Detail = "Aponta para um programa que não existe mais: " + target,
            });
        }

        // Itens de inicialização quebrados
        r.Report("Verificando itens de inicialização quebrados…", true);
        foreach (var item in Startup.All(includeMicrosoft: false))
        {
            if (item.Kind == StartupKind.Service) continue;
            if (item.Exe == null || !Heuristics.IsMissing(item.Exe)) continue;
            o.Add(new Finding
            {
                Group = "Itens de inicialização quebrados", Title = item.Name, Path = item.FilePath, Severity = Severity.Low,
                Action = ActionKind.DisableStartup, Startup = item.Kind, RegKey = item.RegKey, RegValue = item.RegValue,
                TaskPath = item.TaskPath,
                Detail = $"{item.Where} • o programa não existe mais: {item.Exe}",
            });
        }

        // Entradas de desinstalação de programas que já sumiram
        r.Report("Verificando a lista de programas instalados…", true);
        foreach (var p in Installed.Programs())
        {
            if (p.SystemComponent || p.IsUpdate || p.WindowsInstaller || string.IsNullOrEmpty(p.Uninstall)) continue;
            var un = Heuristics.ExePath(p.Uninstall);
            if (un == null || !Heuristics.IsMissing(un)) continue;
            if (p.InstallDir != null && Directory.Exists(p.InstallDir)) continue;
            if (p.MainExe != null && File.Exists(p.MainExe)) continue;
            o.Add(new Finding
            {
                Group = "Entradas de desinstalação quebradas", Title = p.Name, Severity = Severity.Low,
                Action = ActionKind.RemoveRegistryKey, RegKey = p.KeyPath,
                Detail = "Aparece em Programas instalados, mas o desinstalador e os arquivos não existem mais. A chave é salva em .reg antes de remover."
                         + (Reg.IsMachine(p.KeyPath) && !Elevation.IsAdmin ? " Pede administrador." : ""),
            });
        }

        return o;
    }
}
