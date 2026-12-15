using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Capivara;

public sealed class StartupItem
{
    public StartupKind Kind;
    public string Name = "";
    public string Command = "";
    public string? Exe;
    public string Where = "";
    public string? RegKey;
    public string? RegValue;
    public string? TaskPath;
    public string? ServiceName;
    public string? FilePath;
    public bool Enabled = true;
    public bool Machine;
    public bool MicrosoftTask;
}

/// Tudo o que inicia sozinho: chaves Run, pasta Inicializar, tarefas agendadas e serviços.
public static class Startup
{
    static readonly (string key, string approved, string label)[] runKeys =
    {
        (@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", "Registro (usuário) › Run"),
        (@"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce", "", "Registro (usuário) › RunOnce"),
        (@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", "Registro (computador) › Run"),
        (@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "", "Registro (computador) › RunOnce"),
        (@"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32", "Registro (computador, 32 bits) › Run"),
        (@"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "", "Registro (computador, 32 bits) › RunOnce"),
    };

    /// No Gerenciador de Tarefas, itens desativados ficam marcados em StartupApproved (primeiro byte ímpar).
    static bool IsDisabled(string approvedKey, string name)
    {
        if (approvedKey.Length == 0) return false;
        using var k = Reg.Open(approvedKey);
        var b = Reg.Bin(k, name);
        return b != null && b.Length > 0 && (b[0] & 1) == 1;
    }

    public static List<StartupItem> All(bool includeMicrosoft = false)
    {
        var list = new List<StartupItem>();

        foreach (var (key, approved, label) in runKeys)
        {
            using var k = Reg.Open(key);
            foreach (var v in Reg.Values(k))
            {
                var cmd = Reg.Str(k, v) ?? "";
                list.Add(new StartupItem
                {
                    Kind = StartupKind.RunValue, Name = v.Length == 0 ? "(padrão)" : v, Command = cmd,
                    Exe = Heuristics.ExePath(cmd), Where = label, RegKey = key, RegValue = v,
                    Enabled = !IsDisabled(approved, v), Machine = Reg.IsMachine(key),
                });
            }
        }

        foreach (var (dir, machine, approved) in new[]
                 {
                     (FS.StartupUser, false, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
                     (FS.StartupCommon, true, @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
                 })
        {
            foreach (var name in FS.List(dir))
            {
                if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                var file = Path.Combine(dir, name);
                string cmd = file;
                string? exe = file;
                if (name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    var s = Com.Shortcut(file);
                    if (s != null && s.Value.target.Length > 0)
                    {
                        exe = s.Value.target;
                        cmd = "\"" + s.Value.target + "\" " + s.Value.args;
                    }
                    else exe = null;
                }
                list.Add(new StartupItem
                {
                    Kind = StartupKind.StartupFolder, Name = Path.GetFileNameWithoutExtension(name), Command = cmd.Trim(), Exe = exe,
                    Where = machine ? "Pasta Inicializar (todos os usuários)" : "Pasta Inicializar", FilePath = file,
                    Enabled = !IsDisabled(approved, name), Machine = machine,
                });
            }
        }

        foreach (var t in Com.ScheduledTasks())
        {
            bool ms = t.Path.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase);
            var exe = Heuristics.ExePath(t.Exe.Contains(' ') && !t.Exe.StartsWith('"') ? "\"" + t.Exe + "\"" : t.Exe);
            if (ms && !includeMicrosoft)
            {
                // Tarefas da pasta \Microsoft\ só interessam se rodam algo fora das pastas do sistema.
                if (exe == null || FS.IsUnder(exe, FS.WinDir) || FS.IsUnder(exe, FS.ProgramFiles) || FS.IsUnder(exe, FS.ProgramFilesX86))
                    continue;
            }
            list.Add(new StartupItem
            {
                Kind = StartupKind.ScheduledTask, Name = t.Path.TrimStart('\\'), Command = (t.Exe + " " + t.Args).Trim(), Exe = exe,
                Where = "Tarefa agendada", TaskPath = t.Path, Enabled = t.Enabled, Machine = true, MicrosoftTask = ms,
            });
        }

        using (var services = Reg.Open(@"HKLM\SYSTEM\CurrentControlSet\Services"))
        {
            foreach (var name in Reg.SubKeys(services))
            {
                try
                {
                    using var s = services!.OpenSubKey(name);
                    if (s == null) continue;
                    var type = Reg.Num(s, "Type") ?? 0;
                    if ((type & 0x30) == 0) continue; // drivers
                    var start = Reg.Num(s, "Start") ?? 4;
                    if (start != 2) continue; // só os automáticos
                    var image = Reg.Str(s, "ImagePath");
                    if (string.IsNullOrEmpty(image)) continue;
                    var exe = Heuristics.ExePath(image);
                    if (!includeMicrosoft && exe != null && FS.IsUnder(exe, FS.WinDir)) continue;
                    var display = Reg.Str(s, "DisplayName") ?? name;
                    if (display.StartsWith('@')) display = name;
                    list.Add(new StartupItem
                    {
                        Kind = StartupKind.Service, Name = display, Command = image, Exe = exe, Where = "Serviço automático",
                        ServiceName = name, Machine = true,
                    });
                }
                catch { }
            }
        }

        return list;
    }
}
