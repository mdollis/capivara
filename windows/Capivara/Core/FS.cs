using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace Capivara;

public static class FS
{
    public static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    public static readonly string Home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    public static readonly string AppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    public static readonly string LocalAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    public static readonly string LocalLow = Path.Combine(Home, "AppData", "LocalLow");
    public static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    public static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    public static readonly string System32 = Environment.SystemDirectory;
    public static readonly string ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    public static readonly string ProgramFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
    public static readonly string Public = Environment.GetEnvironmentVariable("PUBLIC") ?? @"C:\Users\Public";
    public static readonly string Temp = Path.GetTempPath().TrimEnd('\\');
    public static readonly string Documents = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
    public static readonly string Desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
    public static readonly string Pictures = Environment.GetFolderPath(Environment.SpecialFolder.MyPictures);
    public static readonly string Videos = Environment.GetFolderPath(Environment.SpecialFolder.MyVideos);
    public static readonly string Music = Environment.GetFolderPath(Environment.SpecialFolder.MyMusic);
    public static readonly string Downloads = Native.KnownFolder(new Guid("374DE290-123F-4565-9164-39C4925E467B"))
                                             ?? Path.Combine(Home, "Downloads");
    public static readonly string StartMenuUser = Path.Combine(AppData, @"Microsoft\Windows\Start Menu\Programs");
    public static readonly string StartMenuCommon = Path.Combine(ProgramData, @"Microsoft\Windows\Start Menu\Programs");
    public static readonly string StartupUser = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
    public static readonly string StartupCommon = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
    public static readonly string BackupDir = Path.Combine(LocalAppData, "Capivara", "Backups");

    public static bool Exists(string p) => File.Exists(p) || Directory.Exists(p);

    public static bool IsDir(string p) => Directory.Exists(p);

    public static string[] List(string dir) => TryList(dir) ?? Array.Empty<string>();

    /// null quando a pasta não pode ser lida (sem permissão ou inexistente).
    public static string[]? TryList(string dir)
    {
        try
        {
            var names = Directory.EnumerateFileSystemEntries(dir).Select(Path.GetFileName).OfType<string>().ToArray();
            Array.Sort(names, StringComparer.OrdinalIgnoreCase);
            return names;
        }
        catch { return null; }
    }

    public static string[] Dirs(string dir)
    {
        try
        {
            var names = Directory.EnumerateDirectories(dir).Select(Path.GetFileName).OfType<string>().ToArray();
            Array.Sort(names, StringComparer.OrdinalIgnoreCase);
            return names;
        }
        catch { return Array.Empty<string>(); }
    }

    public static DateTime? Modified(string p)
    {
        try
        {
            if (File.Exists(p)) return File.GetLastWriteTime(p);
            if (Directory.Exists(p)) return Directory.GetLastWriteTime(p);
        }
        catch { }
        return null;
    }

    public static DateTime? Created(string p)
    {
        try
        {
            if (File.Exists(p)) return File.GetCreationTime(p);
            if (Directory.Exists(p)) return Directory.GetCreationTime(p);
        }
        catch { }
        return null;
    }

    /// Data mais recente entre a pasta e o que está diretamente dentro dela.
    public static DateTime? NewestTopLevel(string dir)
    {
        DateTime? newest = Modified(dir);
        try
        {
            foreach (var e in new DirectoryInfo(dir).EnumerateFileSystemInfos())
                if (newest == null || e.LastWriteTime > newest) newest = e.LastWriteTime;
        }
        catch { }
        return newest;
    }

    public static readonly EnumerationOptions Deep = new()
    {
        RecurseSubdirectories = true,
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint,
        ReturnSpecialDirectories = false,
    };

    public static readonly EnumerationOptions Shallow = new()
    {
        RecurseSubdirectories = false,
        IgnoreInaccessible = true,
        AttributesToSkip = 0,
        ReturnSpecialDirectories = false,
    };

    /// Tamanho em bytes (recursivo para pastas, sem seguir junções).
    public static long Size(string p, int minAgeHours = 0)
    {
        try
        {
            if (File.Exists(p)) return new FileInfo(p).Length;
            if (!Directory.Exists(p)) return 0;
            var cutoff = DateTime.Now.AddHours(-minAgeHours);
            long total = 0;
            foreach (var f in new DirectoryInfo(p).EnumerateFiles("*", Deep))
            {
                try
                {
                    if (minAgeHours > 0 && f.LastWriteTime > cutoff) continue;
                    total += f.Length;
                }
                catch { }
            }
            return total;
        }
        catch { return 0; }
    }

    public static long SizeAll(IEnumerable<string> paths, int minAgeHours = 0) => paths.Sum(p => Size(p, minAgeHours));

    public static int CountFiles(string dir)
    {
        try { return new DirectoryInfo(dir).EnumerateFiles("*", Deep).Count(); }
        catch { return 0; }
    }

    public static string Fmt(long b)
    {
        if (b < 1024) return b + " bytes";
        string[] units = { "KB", "MB", "GB", "TB" };
        double v = b;
        int i = -1;
        do { v /= 1024; i++; } while (v >= 1024 && i < units.Length - 1);
        return v.ToString(v >= 100 ? "0" : "0.#", PtBr) + " " + units[i];
    }

    public static string Date(DateTime? d) => d?.ToString("dd/MM/yyyy", PtBr) ?? "?";

    public static string DateTimeText(DateTime? d) => d?.ToString("dd/MM/yyyy HH:mm", PtBr) ?? "?";

    public static int DaysAgo(DateTime d) => Math.Max(0, (int)(DateTime.Now - d).TotalDays);

    /// Minúsculas, sem acentos, só letras e números — para comparar nomes.
    public static string Normalize(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s.Normalize(NormalizationForm.FormD))
        {
            if (CharUnicodeInfo.GetUnicodeCategory(ch) == UnicodeCategory.NonSpacingMark) continue;
            if (char.IsLetterOrDigit(ch)) sb.Append(char.ToLowerInvariant(ch));
        }
        return sb.ToString();
    }

    public static bool IsUnder(string path, string root)
    {
        if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(root)) return false;
        var r = root.TrimEnd('\\') + "\\";
        return path.StartsWith(r, StringComparison.OrdinalIgnoreCase);
    }

    public static bool SamePath(string a, string b) =>
        string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);

    public static string Expand(string s) => Environment.ExpandEnvironmentVariables(s);

    public static bool CanRead(string dir)
    {
        try { using var e = Directory.EnumerateFileSystemEntries(dir).GetEnumerator(); e.MoveNext(); return true; }
        catch { return false; }
    }
}
