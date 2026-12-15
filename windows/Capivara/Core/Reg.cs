using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using Microsoft.Win32;

namespace Capivara;

public static class Reg
{
    public static (RegistryHive hive, string sub)? Split(string full)
    {
        var i = full.IndexOf('\\');
        var root = (i < 0 ? full : full[..i]).ToUpperInvariant();
        var sub = i < 0 ? "" : full[(i + 1)..];
        RegistryHive? hive = root switch
        {
            "HKCU" or "HKEY_CURRENT_USER" => RegistryHive.CurrentUser,
            "HKLM" or "HKEY_LOCAL_MACHINE" => RegistryHive.LocalMachine,
            "HKU" or "HKEY_USERS" => RegistryHive.Users,
            "HKCR" or "HKEY_CLASSES_ROOT" => RegistryHive.ClassesRoot,
            _ => null,
        };
        return hive == null ? null : (hive.Value, sub);
    }

    public static RegistryKey? Open(string full, bool writable = false)
    {
        var s = Split(full);
        if (s == null) return null;
        try { return RegistryKey.OpenBaseKey(s.Value.hive, RegistryView.Registry64).OpenSubKey(s.Value.sub, writable); }
        catch (UnauthorizedAccessException) when (writable) { throw; }
        catch (System.Security.SecurityException) when (writable) { throw new UnauthorizedAccessException(); }
        catch { return null; }
    }

    public static string LongName(string full)
    {
        var s = Split(full);
        if (s == null) return full;
        var root = s.Value.hive switch
        {
            RegistryHive.CurrentUser => "HKEY_CURRENT_USER",
            RegistryHive.LocalMachine => "HKEY_LOCAL_MACHINE",
            RegistryHive.Users => "HKEY_USERS",
            _ => "HKEY_CLASSES_ROOT",
        };
        return root + "\\" + s.Value.sub;
    }

    public static bool IsMachine(string full) => Split(full)?.hive == RegistryHive.LocalMachine;

    public static string? Str(RegistryKey? k, string name)
    {
        try
        {
            var v = k?.GetValue(name);
            return v switch
            {
                null => null,
                string s => s,
                string[] a => string.Join(" ", a),
                _ => v.ToString(),
            };
        }
        catch { return null; }
    }

    public static long? Num(RegistryKey? k, string name)
    {
        try
        {
            var v = k?.GetValue(name);
            return v switch
            {
                int i => (uint)i,
                long l => l,
                string s when long.TryParse(s, out var r) => r,
                _ => null,
            };
        }
        catch { return null; }
    }

    public static byte[]? Bin(RegistryKey? k, string name)
    {
        try { return k?.GetValue(name) as byte[]; }
        catch { return null; }
    }

    public static string[] SubKeys(RegistryKey? k)
    {
        try { return k?.GetSubKeyNames() ?? Array.Empty<string>(); }
        catch { return Array.Empty<string>(); }
    }

    public static string[] Values(RegistryKey? k)
    {
        try { return k?.GetValueNames() ?? Array.Empty<string>(); }
        catch { return Array.Empty<string>(); }
    }

    // ---- Backup antes de remover ------------------------------------------------------------

    static string NewBackupPath(string label)
    {
        Directory.CreateDirectory(FS.BackupDir);
        var safe = new string(label.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c).ToArray());
        if (safe.Length > 60) safe = safe[..60];
        return Path.Combine(FS.BackupDir, $"{DateTime.Now:yyyyMMdd-HHmmss}-{safe}.reg");
    }

    static string Escape(string s) => s.Replace("\\", "\\\\").Replace("\"", "\\\"");

    static string Hex(byte[] bytes) => string.Join(",", bytes.Select(b => b.ToString("x2")));

    /// Salva um único valor num .reg (dá para restaurar com duplo clique).
    public static string BackupValue(string keyFull, string valueName)
    {
        using var k = Open(keyFull) ?? throw new InvalidOperationException("Chave não encontrada.");
        var kind = k.GetValueKind(valueName);
        var raw = k.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        string data = kind switch
        {
            RegistryValueKind.String => "\"" + Escape(raw as string ?? "") + "\"",
            RegistryValueKind.ExpandString => "hex(2):" + Hex(Encoding.Unicode.GetBytes((raw as string ?? "") + "\0")),
            RegistryValueKind.DWord => "dword:" + ((uint)(int)(raw ?? 0)).ToString("x8"),
            RegistryValueKind.QWord => "hex(b):" + Hex(BitConverter.GetBytes((long)(raw ?? 0L))),
            RegistryValueKind.MultiString => "hex(7):" + Hex(Encoding.Unicode.GetBytes(string.Join("\0", raw as string[] ?? Array.Empty<string>()) + "\0\0")),
            _ => "hex:" + Hex(raw as byte[] ?? Array.Empty<byte>()),
        };
        var name = valueName.Length == 0 ? "@" : "\"" + Escape(valueName) + "\"";
        var path = NewBackupPath(valueName.Length == 0 ? "padrao" : valueName);
        File.WriteAllText(path, $"Windows Registry Editor Version 5.00\r\n\r\n[{LongName(keyFull)}]\r\n{name}={data}\r\n", Encoding.Unicode);
        return path;
    }

    /// Exporta a chave inteira com o reg.exe do Windows.
    public static string BackupKey(string keyFull)
    {
        var path = NewBackupPath(keyFull.Split('\\').Last());
        var r = Run.Exe(Path.Combine(FS.System32, "reg.exe"), $"export \"{LongName(keyFull)}\" \"{path}\" /y", 30);
        if (r.Exit != 0 || !File.Exists(path)) throw new InvalidOperationException("Não foi possível salvar o backup da chave.");
        return path;
    }
}

public static class Run
{
    public sealed record Result(int Exit, string Out);

    /// Executa um programa sem janela e espera terminar (com limite de tempo).
    public static Result Exe(string exe, string args, int timeoutSeconds = 30)
    {
        try
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi);
            if (p == null) return new Result(-1, "");
            var outTask = p.StandardOutput.ReadToEndAsync();
            var errTask = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutSeconds * 1000))
            {
                try { p.Kill(true); } catch { }
                return new Result(-1, "tempo esgotado");
            }
            return new Result(p.ExitCode, outTask.Result + errTask.Result);
        }
        catch (Exception e) { return new Result(-1, e.Message); }
    }
}
