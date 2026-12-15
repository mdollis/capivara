using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using Microsoft.Win32;

namespace Capivara;

public static class Actions
{
    public static List<string> Describe(Finding f)
    {
        switch (f.Action)
        {
            case ActionKind.Trash:
                return Paths(f).Select(p => "Mover para a Lixeira: " + p).ToList();
            case ActionKind.CleanFolder:
                return Paths(f).Select(p => "Apagar o conteúdo de " + p + (f.MinAgeHours > 0 ? $" (só o que tem mais de {f.MinAgeHours} h)" : "")).ToList();
            case ActionKind.EmptyRecycleBin:
                return new() { "Apagar DEFINITIVAMENTE todo o conteúdo da Lixeira (não dá para desfazer)" };
            case ActionKind.Uninstall:
                return new() { "Abrir o desinstalador do programa: " + (f.Command ?? "?") };
            case ActionKind.DisableStartup:
                return f.Startup switch
                {
                    StartupKind.RunValue => new() { $"Remover \"{f.RegValue}\" de {f.RegKey} (backup .reg salvo antes)" },
                    StartupKind.StartupFolder => new() { "Mover o atalho para a Lixeira: " + f.Path },
                    StartupKind.ScheduledTask => new() { "Desativar a tarefa agendada " + f.TaskPath },
                    _ => new() { $"Desativar e parar o serviço {f.ServiceName} (pede administrador)" },
                };
            case ActionKind.KillProcess:
                return new() { $"Encerrar o processo PID {f.Pid}" };
            case ActionKind.RemoveRegistryKey:
                return new() { $"Remover a chave {f.RegKey} (backup .reg salvo antes)" };
            default:
                return new();
        }
    }

    static IEnumerable<string> Paths(Finding f) => (f.Path == null ? Array.Empty<string>() : new[] { f.Path }).Concat(f.ExtraPaths);

    /// Bloqueante: chame fora da thread da interface. Esvaziar a Lixeira roda primeiro,
    /// para não apagar definitivamente o que este mesmo lote acabou de mover para lá.
    public static ActionResult Perform(IEnumerable<Finding> items)
    {
        var r = new ActionResult();
        var ordered = items.Where(f => f.Action == ActionKind.EmptyRecycleBin)
                           .Concat(items.Where(f => f.Action != ActionKind.EmptyRecycleBin)).ToList();
        foreach (var f in ordered)
        {
            (bool ok, string reason, bool admin) res;
            try
            {
                res = f.Action switch
                {
                    ActionKind.Trash => Trash(Paths(f)),
                    ActionKind.CleanFolder => Clean(Paths(f), f.MinAgeHours),
                    ActionKind.EmptyRecycleBin => EmptyBin(),
                    ActionKind.Uninstall => Uninstall(f),
                    ActionKind.DisableStartup => Disable(f),
                    ActionKind.KillProcess => Kill(f),
                    ActionKind.RemoveRegistryKey => RemoveKey(f),
                    _ => (true, "", false),
                };
            }
            catch (UnauthorizedAccessException) { res = (false, "Acesso negado.", !Elevation.IsAdmin); }
            catch (Exception e) { res = (false, e.Message, false); }
            if (res.ok) r.Succeeded.Add(f.Id);
            else r.Failures.Add(new ActionFailure { Finding = f, Reason = res.reason, NeedsAdmin = res.admin });
        }
        return r;
    }

    // ---- Lixeira ----------------------------------------------------------------------------

    /// As APIs do Shell preferem uma thread STA.
    static T Sta<T>(Func<T> work)
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA) return work();
        T result = default!;
        Exception? error = null;
        var t = new Thread(() =>
        {
            try { result = work(); }
            catch (Exception e) { error = e; }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.IsBackground = true;
        t.Start();
        t.Join();
        if (error != null) throw error;
        return result;
    }

    public static (bool ok, string reason, bool admin) Trash(IEnumerable<string> paths)
    {
        var errors = new List<string>();
        bool admin = false;
        foreach (var p in paths)
        {
            if (!FS.Exists(p)) continue;
            if (Safety.IsProtected(p)) { errors.Add(p + ": caminho protegido"); continue; }
            int code = Sta(() =>
            {
                var op = new Native.SHFILEOPSTRUCT
                {
                    wFunc = Native.FO_DELETE,
                    pFrom = p + "\0",
                    fFlags = (ushort)(Native.FOF_ALLOWUNDO | Native.FOF_NOCONFIRMATION | Native.FOF_SILENT
                                      | Native.FOF_NOERRORUI | Native.FOF_WANTNUKEWARNING),
                };
                return Native.SHFileOperation(ref op);
            });
            if (FS.Exists(p))
            {
                if (code == 5 || code == 0x78 || code == 0x10000 + 5) admin = true;
                errors.Add($"{p}: {Describe(code)}");
            }
        }
        if (errors.Count > 0 && !Elevation.IsAdmin && errors.Any(e => e.Contains("acesso negado", StringComparison.OrdinalIgnoreCase))) admin = true;
        return (errors.Count == 0, string.Join("\n", errors), admin && !Elevation.IsAdmin);
    }

    static string Describe(int code) => code switch
    {
        0 => "não foi movido (cancelado)",
        5 or 0x78 => "acesso negado",
        32 or 0x20 => "em uso por outro programa",
        0x4C7 => "cancelado",
        _ => new Win32Exception(code).Message,
    };

    /// Apaga o conteúdo de pastas de cache/temporários. Arquivos em uso ficam (e não contam como falha).
    public static (bool ok, string reason, bool admin) Clean(IEnumerable<string> dirs, int minAgeHours)
    {
        var cutoff = DateTime.Now.AddHours(-minAgeHours);
        int denied = 0, removed = 0;
        foreach (var dir in dirs)
        {
            if (!Directory.Exists(dir)) continue;
            if (Safety.IsProtected(Path.Combine(dir, "x")) ) { return (false, dir + ": caminho protegido", false); }
            DirectoryInfo root;
            try { root = new DirectoryInfo(dir); _ = root.GetFileSystemInfos(); }
            catch (UnauthorizedAccessException) { denied++; continue; }
            foreach (var f in root.EnumerateFiles("*", FS.Deep))
            {
                try
                {
                    if (minAgeHours > 0 && f.LastWriteTime > cutoff) continue;
                    if (f.IsReadOnly) f.IsReadOnly = false;
                    f.Delete();
                    removed++;
                }
                catch (UnauthorizedAccessException) { denied++; }
                catch { /* em uso: fica */ }
            }
            // Remove as subpastas que ficaram vazias (de baixo para cima).
            try
            {
                foreach (var d in root.EnumerateDirectories("*", FS.Deep).OrderByDescending(d => d.FullName.Length))
                {
                    try { if (!d.EnumerateFileSystemInfos().Any()) d.Delete(); } catch { }
                }
            }
            catch { }
        }
        if (denied > 0 && removed == 0)
            return (false, $"Acesso negado a {denied} arquivo(s).", !Elevation.IsAdmin);
        return (true, "", false);
    }

    static (bool, string, bool) EmptyBin()
    {
        int hr = Sta(() => Native.SHEmptyRecycleBin(IntPtr.Zero, null, 0x1 | 0x2 | 0x4));
        if (hr == 0 || hr == unchecked((int)0x8000FFFF)) return (true, "", false); // E_UNEXPECTED = já vazia
        return (false, "Não foi possível esvaziar a Lixeira (código 0x" + hr.ToString("X8") + ").", false);
    }

    // ---- Desinstalar -------------------------------------------------------------------------

    static (bool, string, bool) Uninstall(Finding f)
    {
        var cmd = f.Command;
        if (string.IsNullOrWhiteSpace(cmd)) return (false, "O programa não informa um desinstalador.", false);
        cmd = FS.Expand(cmd.Trim());
        string exe, args;
        if (cmd.StartsWith("msiexec", StringComparison.OrdinalIgnoreCase))
        {
            exe = Path.Combine(FS.System32, "msiexec.exe");
            args = cmd[(cmd.IndexOf(' ') < 0 ? cmd.Length : cmd.IndexOf(' '))..].Trim();
            args = System.Text.RegularExpressions.Regex.Replace(args, @"/I\s*\{", "/X{", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        }
        else
        {
            var path = Heuristics.ExePath(cmd);
            if (path == null || !File.Exists(path)) return (false, "O desinstalador não existe mais: " + cmd, false);
            exe = path;
            var at = cmd.IndexOf(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase);
            args = at < 0 ? "" : cmd[(at + Path.GetFileName(path).Length)..].TrimStart('"').Trim();
        }
        Process? p;
        try { p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true }); }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { return (false, "Cancelado: a permissão não foi concedida.", false); }
        p?.WaitForExit();
        // Muitos desinstaladores se copiam para uma pasta temporária e continuam rodando: espera a entrada sumir.
        var until = DateTime.Now.AddSeconds(90);
        while (DateTime.Now < until)
        {
            using var k = Reg.Open(f.RegKey ?? "");
            if (k == null) return (true, "", false);
            Thread.Sleep(1500);
        }
        return (false, "A desinstalação não foi concluída (ou ainda está em andamento). Termine no desinstalador e puxe a capivara de novo.", false);
    }

    // ---- Inicialização ------------------------------------------------------------------------

    static (bool, string, bool) Disable(Finding f)
    {
        switch (f.Startup)
        {
            case StartupKind.RunValue:
            {
                if (f.RegKey == null || f.RegValue == null) return (false, "Item desconhecido.", false);
                using (var check = Reg.Open(f.RegKey))
                    if (check?.GetValue(f.RegValue) == null) return (true, "", false); // já não existe
                Reg.BackupValue(f.RegKey, f.RegValue);
                using var k = Reg.Open(f.RegKey, writable: true);
                if (k == null) return (false, "Chave não encontrada.", false);
                k.DeleteValue(f.RegValue, false);
                return (true, "", false);
            }
            case StartupKind.StartupFolder:
                return Trash(f.Path == null ? Array.Empty<string>() : new[] { f.Path });
            case StartupKind.ScheduledTask:
            {
                var r = Run.Exe(Path.Combine(FS.System32, "schtasks.exe"), $"/Change /TN \"{f.TaskPath}\" /DISABLE");
                return r.Exit == 0 ? (true, "", false) : (false, "Não foi possível desativar a tarefa.", !Elevation.IsAdmin);
            }
            default:
            {
                if (!Elevation.IsAdmin) return (false, "Serviços só podem ser desativados como administrador.", true);
                var sc = Path.Combine(FS.System32, "sc.exe");
                var r = Run.Exe(sc, $"config \"{f.ServiceName}\" start= disabled");
                Run.Exe(sc, $"stop \"{f.ServiceName}\"");
                return r.Exit == 0 ? (true, "", false) : (false, "Não foi possível desativar o serviço: " + r.Out.Trim(), false);
            }
        }
    }

    static (bool, string, bool) RemoveKey(Finding f)
    {
        if (f.RegKey == null) return (false, "Chave desconhecida.", false);
        var split = Reg.Split(f.RegKey);
        if (split == null) return (false, "Chave desconhecida.", false);
        using (var check = Reg.Open(f.RegKey)) if (check == null) return (true, "", false);
        Reg.BackupKey(f.RegKey);
        using var root = RegistryKey.OpenBaseKey(split.Value.hive, RegistryView.Registry64);
        root.DeleteSubKeyTree(split.Value.sub, false);
        return (true, "", false);
    }

    // ---- Processos ---------------------------------------------------------------------------

    /// O PID ainda é o mesmo programa que foi analisado (e não um número reaproveitado)?
    public static bool SameProcess(Process p, Finding f)
    {
        try
        {
            if (f.ProcessStart is long start && p.StartTime.ToFileTimeUtc() != start) return false;
        }
        catch { }
        if (f.Path != null)
        {
            var now = Native.ProcessPath(p.Id);
            if (now != null && !string.Equals(now, f.Path, StringComparison.OrdinalIgnoreCase)) return false;
        }
        return true;
    }

    static (bool, string, bool) Kill(Finding f)
    {
        if (f.Pid is not int pid) return (true, "", false);
        Process p;
        try { p = Process.GetProcessById(pid); }
        catch (ArgumentException) { return (true, "", false); } // já encerrado
        using (p)
        {
            if (!SameProcess(p, f)) return (true, "", false); // o número foi reaproveitado: não encerra nada
            try
            {
                p.Kill();
                p.WaitForExit(3000);
                return (true, "", false);
            }
            catch (Win32Exception e) when (e.NativeErrorCode == 5)
            {
                return (false, "Acesso negado.", !Elevation.IsAdmin);
            }
            catch (InvalidOperationException) { return (true, "", false); }
        }
    }
}
