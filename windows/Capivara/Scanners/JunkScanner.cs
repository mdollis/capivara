using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace Capivara;

public static class JunkScanner
{
    static readonly HashSet<string> cacheNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Cache", "Code Cache", "GPUCache", "CachedData", "ShaderCache", "DawnCache", "DawnGraphiteCache",
        "DawnWebGPUCache", "GrShaderCache", "GraphiteDawnCache", "CachedExtensionVSIXs", "Caches", "cache2",
    };

    /// Pastas de navegadores (tratadas à parte) e do próprio Windows.
    static readonly string[] skipRoots =
    {
        @"Google\Chrome", @"Microsoft\Edge", @"BraveSoftware", @"Vivaldi", @"Mozilla", @"Opera Software", @"Packages",
        @"Microsoft\Windows", @"Microsoft\OneDrive", @"Temp", @"Capivara",
    };

    public static List<Finding> Scan(Reporter r)
    {
        var o = new List<Finding>();

        // Temporários
        r.Report("Analisando arquivos temporários…", true);
        var userTemp = FS.Size(FS.Temp, 24);
        if (userTemp >= 1_000_000)
            o.Add(new Finding
            {
                Group = "Arquivos temporários", Title = "Temporários do usuário", Path = FS.Temp, Size = userTemp,
                Detail = "Arquivos com mais de 24 horas. O que estiver em uso fica.", Action = ActionKind.CleanFolder,
                MinAgeHours = 24, Preselected = true,
            });
        var winTemp = Path.Combine(FS.WinDir, "Temp");
        if (FS.CanRead(winTemp))
        {
            var s = FS.Size(winTemp, 24);
            if (s >= 1_000_000)
                o.Add(new Finding
                {
                    Group = "Arquivos temporários", Title = "Temporários do Windows", Path = winTemp, Size = s,
                    Detail = "Arquivos com mais de 24 horas." + (Elevation.IsAdmin ? "" : " Pode pedir administrador."),
                    Action = ActionKind.CleanFolder, MinAgeHours = 24, Preselected = Elevation.IsAdmin,
                });
        }

        // Navegadores
        r.Report("Analisando caches de navegadores…", true);
        var browsers = new (string name, string root)[]
        {
            ("Google Chrome", Path.Combine(FS.LocalAppData, @"Google\Chrome\User Data")),
            ("Microsoft Edge", Path.Combine(FS.LocalAppData, @"Microsoft\Edge\User Data")),
            ("Brave", Path.Combine(FS.LocalAppData, @"BraveSoftware\Brave-Browser\User Data")),
            ("Vivaldi", Path.Combine(FS.LocalAppData, @"Vivaldi\User Data")),
            ("Opera", Path.Combine(FS.LocalAppData, @"Opera Software\Opera Stable")),
            ("Opera GX", Path.Combine(FS.LocalAppData, @"Opera Software\Opera GX Stable")),
        };
        foreach (var (name, root) in browsers)
        {
            if (!Directory.Exists(root)) continue;
            r.Report("Caches: " + name);
            var dirs = new List<string>();
            foreach (var top in new[] { "ShaderCache", "GrShaderCache", "GraphiteDawnCache", "Cache", "Code Cache", "GPUCache" })
                if (Directory.Exists(Path.Combine(root, top))) dirs.Add(Path.Combine(root, top));
            foreach (var profile in FS.Dirs(root).Where(p => p == "Default" || p.StartsWith("Profile ") || p.StartsWith("Guest")))
                foreach (var c in new[] { "Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache" })
                {
                    var p = Path.Combine(root, profile, c);
                    if (Directory.Exists(p)) dirs.Add(p);
                }
            AddCache(o, "Caches de navegadores", name, dirs, "Cache do navegador — recriado automaticamente. Feche o navegador para limpar tudo.", true);
        }
        var ffProfiles = Path.Combine(FS.LocalAppData, @"Mozilla\Firefox\Profiles");
        AddCache(o, "Caches de navegadores", "Mozilla Firefox",
                 FS.Dirs(ffProfiles).Select(p => Path.Combine(ffProfiles, p, "cache2")).Where(Directory.Exists).ToList(),
                 "Cache do navegador — recriado automaticamente. Feche o navegador para limpar tudo.", true);

        // Caches de aplicativos
        r.Report("Analisando caches de aplicativos…", true);
        var appCaches = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in new[] { FS.AppData, FS.LocalAppData, FS.LocalLow })
            FindCaches(root, root, 0, appCaches, r);
        foreach (var (app, dirs) in appCaches.OrderBy(k => k.Key))
            AddCache(o, "Caches de aplicativos", app, dirs, "Cache — o programa recria automaticamente quando precisar.", true);
        foreach (var (title, path) in new[]
                 {
                     ("Cache da internet do Windows", Path.Combine(FS.LocalAppData, @"Microsoft\Windows\INetCache")),
                     ("Cache de shaders do DirectX", Path.Combine(FS.LocalAppData, "D3DSCache")),
                     ("Cache de shaders da NVIDIA", Path.Combine(FS.LocalAppData, @"NVIDIA\DXCache")),
                     ("Cache OpenGL da NVIDIA", Path.Combine(FS.LocalAppData, @"NVIDIA\GLCache")),
                     ("Cache de shaders da AMD", Path.Combine(FS.LocalAppData, @"AMD\DxCache")),
                     ("Cache de shaders da AMD (DX12)", Path.Combine(FS.LocalAppData, @"AMD\DxcCache")),
                 })
            AddCache(o, "Caches de aplicativos", title, Directory.Exists(path) ? new() { path } : new(),
                     "Cache — recriado automaticamente quando precisar.", true);

        // Falhas
        r.Report("Procurando relatórios de falhas…", true);
        foreach (var (title, path, pre) in new[]
                 {
                     ("Despejos de falhas de programas", Path.Combine(FS.LocalAppData, "CrashDumps"), true),
                     ("Relatórios de erro do Windows (usuário)", Path.Combine(FS.LocalAppData, @"Microsoft\Windows\WER"), true),
                     ("Relatórios de erro do Windows (sistema)", Path.Combine(FS.ProgramData, @"Microsoft\Windows\WER"), Elevation.IsAdmin),
                     ("Minidumps de tela azul", Path.Combine(FS.WinDir, "Minidump"), Elevation.IsAdmin),
                     ("Relatórios do kernel", Path.Combine(FS.WinDir, "LiveKernelReports"), Elevation.IsAdmin),
                 })
        {
            if (!Directory.Exists(path)) continue;
            var s = FS.Size(path);
            if (s < 1_000_000) continue;
            o.Add(new Finding
            {
                Group = "Relatórios de falhas", Title = title, Path = path, Size = s, Action = ActionKind.CleanFolder,
                Detail = "Registros de travamentos antigos — seguros de apagar.", Preselected = pre,
            });
        }
        var memDump = Path.Combine(FS.WinDir, "MEMORY.DMP");
        if (File.Exists(memDump))
            o.Add(new Finding
            {
                Group = "Relatórios de falhas", Title = "Despejo de memória da última tela azul", Path = memDump, Size = FS.Size(memDump),
                Detail = "Só é útil para diagnosticar a falha. Requer administrador.", Action = ActionKind.Trash,
            });

        // Windows Update
        r.Report("Verificando atualizações baixadas…", true);
        var sd = Path.Combine(FS.WinDir, @"SoftwareDistribution\Download");
        if (FS.CanRead(sd))
        {
            var s = FS.Size(sd);
            if (s >= 50_000_000)
                o.Add(new Finding
                {
                    Group = "Atualizações do Windows", Title = "Arquivos de atualização já baixados", Path = sd, Size = s,
                    Detail = "O Windows baixa de novo se precisar. Requer administrador.", Action = ActionKind.CleanFolder,
                });
        }
        var old = Path.Combine(Path.GetPathRoot(FS.WinDir) ?? @"C:\", "Windows.old");
        if (Directory.Exists(old))
            o.Add(new Finding
            {
                Group = "Atualizações do Windows", Title = "Instalação anterior do Windows (Windows.old)", Path = old,
                Detail = "Costuma ocupar vários GB. Remova em Configurações › Sistema › Armazenamento › Arquivos temporários.",
                Action = ActionKind.OpenUrl, Url = "ms-settings:storagepolicies", Severity = Severity.Info,
            });

        // Desenvolvimento
        r.Report("Analisando arquivos de desenvolvimento…", true);
        var dev = new (string path, string title, bool pre)[]
        {
            (Path.Combine(FS.LocalAppData, "npm-cache"), "npm — cache de pacotes", true),
            (Path.Combine(FS.AppData, "npm-cache"), "npm — cache de pacotes (antigo)", true),
            (Path.Combine(FS.LocalAppData, @"Yarn\Cache"), "Yarn — cache", true),
            (Path.Combine(FS.LocalAppData, @"pnpm\store"), "pnpm — store global", false),
            (Path.Combine(FS.LocalAppData, @"pip\Cache"), "pip (Python) — cache", true),
            (Path.Combine(FS.LocalAppData, @"NuGet\v3-cache"), "NuGet — cache HTTP", true),
            (Path.Combine(FS.Home, @".nuget\packages"), "NuGet — pacotes globais", false),
            (Path.Combine(FS.Home, @".gradle\caches"), "Gradle — cache", true),
            (Path.Combine(FS.Home, @".m2\repository"), "Maven — repositório local", false),
            (Path.Combine(FS.Home, @".cargo\registry\cache"), "Cargo (Rust) — cache de crates", true),
            (Path.Combine(FS.LocalAppData, "go-build"), "Go — cache de build", true),
            (Path.Combine(FS.Home, @"go\pkg\mod\cache"), "Go — cache de módulos", true),
            (Path.Combine(FS.LocalAppData, @"Microsoft\VisualStudio\Packages"), "Visual Studio — pacotes de instalação", false),
            (Path.Combine(FS.Home, @".android\avd"), "Android — emuladores (AVD)", false),
        };
        foreach (var (path, title, pre) in dev)
        {
            if (!Directory.Exists(path)) continue;
            r.Report("Medindo " + title + "…");
            var s = FS.Size(path);
            if (s < 5_000_000) continue;
            o.Add(new Finding
            {
                Group = "Arquivos de desenvolvimento", Title = title, Path = path, Size = s, Action = ActionKind.CleanFolder, Preselected = pre,
                Detail = pre ? "Recriado automaticamente no próximo build/instalação." : "Pode ser baixado/gerado de novo, mas confira antes.",
            });
        }
        var dotCache = Path.Combine(FS.Home, ".cache");
        foreach (var name in FS.Dirs(dotCache))
        {
            var p = Path.Combine(dotCache, name);
            var s = FS.Size(p);
            if (s < 5_000_000) continue;
            o.Add(new Finding
            {
                Group = "Arquivos de desenvolvimento", Title = @".cache\" + name, Path = p, Size = s, Action = ActionKind.CleanFolder,
                Detail = "Cache de ferramenta de linha de comando (modelos/pacotes baixados).",
            });
        }

        // Instaladores em Downloads
        r.Report("Procurando instaladores esquecidos…", true);
        var alwaysInstaller = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".msi", ".msix", ".msixbundle", ".appx", ".appxbundle", ".iso" };
        var setupName = new Regex(@"setup|install|instalador|update|_x64|-x64|win64|win32|_x86", RegexOptions.IgnoreCase);
        foreach (var name in FS.List(FS.Downloads))
        {
            var p = Path.Combine(FS.Downloads, name);
            if (!File.Exists(p)) continue;
            var ext = Path.GetExtension(name);
            bool isInstaller = alwaysInstaller.Contains(ext) || (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) && setupName.IsMatch(name));
            if (!isInstaller) continue;
            var age = FS.Modified(p) is DateTime m ? FS.DaysAgo(m) : 0;
            o.Add(new Finding
            {
                Group = "Instaladores baixados", Title = name, Path = p, Size = FS.Size(p), Action = ActionKind.Trash,
                Detail = $"Instalador baixado há {age} dias — o programa já foi instalado?", Preselected = age > 7,
            });
        }

        // Lixeira
        r.Report("Verificando a Lixeira…", true);
        var bin = Native.RecycleBinInfo();
        if (bin is { items: > 0 } b)
            o.Add(new Finding
            {
                Group = "Lixeira", Title = "Esvaziar a Lixeira", Size = b.size, Action = ActionKind.EmptyRecycleBin,
                Detail = $"{b.items} itens — remoção definitiva.",
            });

        return o;
    }

    static void AddCache(List<Finding> o, string group, string title, List<string> dirs, string detail, bool pre)
    {
        if (dirs.Count == 0) return;
        var s = FS.SizeAll(dirs);
        if (s < 1_000_000) return;
        o.Add(new Finding
        {
            Group = group, Title = title, Path = dirs[0], ExtraPaths = dirs.Skip(1).ToList(), Size = s,
            Action = ActionKind.CleanFolder, Detail = detail, Preselected = pre,
        });
    }

    static void FindCaches(string root, string dir, int depth, Dictionary<string, List<string>> found, Reporter r)
    {
        if (depth > 4) return;
        IEnumerable<string> subs;
        try { subs = Directory.EnumerateDirectories(dir).ToList(); }
        catch { return; }
        foreach (var s in subs)
        {
            var rel = s[(root.Length + 1)..];
            if (depth == 0 || depth == 1)
                if (skipRoots.Any(k => rel.Equals(k, StringComparison.OrdinalIgnoreCase) || rel.StartsWith(k + "\\", StringComparison.OrdinalIgnoreCase)))
                    continue;
            try
            {
                if (new DirectoryInfo(s).Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
            }
            catch { continue; }
            var name = Path.GetFileName(s);
            if (cacheNames.Contains(name) && depth >= 1)
            {
                var parts = rel.Split('\\');
                var app = parts.Length >= 3 ? parts[0] + " " + parts[1] : parts[0];
                if (!found.TryGetValue(app, out var list)) found[app] = list = new();
                list.Add(s);
                r.Report("Caches: " + app);
                continue;
            }
            if (name.Equals("node_modules", StringComparison.OrdinalIgnoreCase) || name.StartsWith('.')) continue;
            FindCaches(root, s, depth + 1, found, r);
        }
    }
}
