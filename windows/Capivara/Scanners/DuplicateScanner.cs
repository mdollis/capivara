using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace Capivara;

public static class DuplicateScanner
{
    const FileAttributes CloudOnly = FileAttributes.Offline | (FileAttributes)0x00040000 | (FileAttributes)0x00400000;

    public static List<Finding> Scan(List<string> folders, long minSize, Reporter r)
    {
        var bySize = new Dictionary<long, HashSet<string>>();
        int count = 0;
        var opts = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.Hidden | FileAttributes.System | FileAttributes.ReparsePoint,
        };
        var appData = Path.Combine(FS.Home, "AppData");

        foreach (var folder in folders.Where(Directory.Exists).Select(f => Native.LongPath(Path.GetFullPath(f))).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            r.Report("Indexando " + folder + "…", true);
            // AppData só é ignorada quando a pasta escolhida está acima dela.
            bool skipAppData = !FS.IsUnder(folder, appData) && !FS.SamePath(folder, appData);
            IEnumerable<FileInfo> files;
            try { files = new DirectoryInfo(folder).EnumerateFiles("*", opts); }
            catch { continue; }
            foreach (var f in files)
            {
                try
                {
                    if (f.Length < minSize) continue;
                    if ((f.Attributes & CloudOnly) != 0) continue; // só na nuvem (OneDrive): ler forçaria o download
                    if ((skipAppData && FS.IsUnder(f.FullName, appData)) || f.FullName.Contains(@"\node_modules\", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!bySize.TryGetValue(f.Length, out var set)) bySize[f.Length] = set = new(StringComparer.OrdinalIgnoreCase);
                    set.Add(f.FullName);
                    if (++count % 300 == 0) r.Report($"Indexados {count} arquivos…");
                }
                catch { }
            }
        }

        var candidates = bySize.Where(kv => kv.Value.Count > 1).ToList();
        var groups = new List<(long size, List<string> paths)>();
        int done = 0;
        foreach (var (size, paths) in candidates)
        {
            r.Report($"Comparando conteúdo ({++done}/{candidates.Count})…");
            // Links físicos apontam para o mesmo conteúdo no disco: não são cópias.
            var seen = new HashSet<string>();
            var distinct = new List<string>();
            foreach (var p in paths)
            {
                var id = Identity(p);
                if (id == null || seen.Add(id)) distinct.Add(p);
            }
            if (distinct.Count < 2) continue;
            // Etapa 1: hash dos primeiros 64 KB
            var partial = new Dictionary<string, List<string>>();
            foreach (var p in distinct)
            {
                var h = Hash(p, 65_536);
                if (h == null) continue;
                if (!partial.TryGetValue(h, out var l)) partial[h] = l = new();
                l.Add(p);
            }
            // Etapa 2: hash completo só onde o começo bate
            foreach (var ps in partial.Values.Where(v => v.Count > 1))
            {
                var full = new Dictionary<string, List<string>>();
                foreach (var p in ps)
                {
                    var h = size <= 65_536 ? "igual" : Hash(p, null);
                    if (h == null) continue;
                    if (!full.TryGetValue(h, out var l)) full[h] = l = new();
                    l.Add(p);
                }
                foreach (var same in full.Values.Where(v => v.Count > 1)) groups.Add((size, same));
            }
        }

        groups.Sort((a, b) => (b.size * (b.paths.Count - 1)).CompareTo(a.size * (a.paths.Count - 1)));
        var o = new List<Finding>();
        int i = 0;
        foreach (var g in groups.Take(3000))
        {
            i++;
            var sorted = g.paths.OrderBy(p => FS.Created(p) ?? DateTime.MaxValue).ThenBy(p => p.Length).ToList();
            var group = $"#{i} {Path.GetFileName(sorted[0])} — {sorted.Count} cópias de {FS.Fmt(g.size)}";
            for (int j = 0; j < sorted.Count; j++)
            {
                var p = sorted[j];
                o.Add(new Finding
                {
                    Group = group, Title = Path.GetFileName(p), Path = p, Size = g.size,
                    Detail = (j == 0 ? "Mais antigo — sugerido manter • " : "Cópia • ") + $"em {Path.GetDirectoryName(p)} • criado {FS.Date(FS.Created(p))}",
                    Severity = j == 0 ? Severity.Ok : Severity.Info, Action = ActionKind.Trash, Preselected = j > 0,
                });
            }
        }
        return o;
    }

    static string? Identity(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var id = Native.FileIdentity(fs.SafeFileHandle);
            return id is { links: > 1 } ? id.Value.id : null;
        }
        catch { return null; }
    }

    public static string? Hash(string path, int? limit)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buf = new byte[1 << 20];
            long remaining = limit ?? long.MaxValue;
            while (remaining > 0)
            {
                int n = fs.Read(buf, 0, (int)Math.Min(buf.Length, remaining));
                if (n <= 0) break;
                sha.AppendData(buf, 0, n);
                remaining -= n;
            }
            return Convert.ToHexString(sha.GetHashAndReset());
        }
        catch { return null; }
    }
}
