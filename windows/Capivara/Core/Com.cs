using System;
using System.Collections.Generic;
using System.IO;

namespace Capivara;

public sealed record SchedTask(string Path, string Name, bool Enabled, string Exe, string Args, string Author);

/// Acesso a objetos COM do Windows (Agendador de Tarefas, atalhos .lnk, propriedades do Shell).
public static class Com
{
    public static List<SchedTask> ScheduledTasks()
    {
        var list = new List<SchedTask>();
        try
        {
            var t = Type.GetTypeFromProgID("Schedule.Service");
            if (t == null) return list;
            dynamic svc = Activator.CreateInstance(t)!;
            svc.Connect();
            Walk(svc.GetFolder("\\"), list, 0);
        }
        catch { }
        return list;
    }

    static void Walk(dynamic folder, List<SchedTask> list, int depth)
    {
        if (depth > 12) return;
        try
        {
            dynamic tasks = folder.GetTasks(1); // inclui ocultas
            int n = tasks.Count;
            for (int i = 1; i <= n; i++)
            {
                try
                {
                    dynamic task = tasks.Item(i);
                    string path = task.Path;
                    string name = task.Name;
                    bool enabled = task.Enabled;
                    dynamic def = task.Definition;
                    string author = "";
                    try { author = (string?)def.RegistrationInfo.Author ?? ""; } catch { }
                    dynamic actions = def.Actions;
                    int na = actions.Count;
                    for (int a = 1; a <= na; a++)
                    {
                        dynamic act = actions.Item(a);
                        if ((int)act.Type != 0) continue; // só ações "executar programa"
                        string exe = (string?)act.Path ?? "";
                        string args = (string?)act.Arguments ?? "";
                        list.Add(new SchedTask(path, name, enabled, exe, args, author));
                    }
                }
                catch { }
            }
        }
        catch { }
        try
        {
            dynamic subs = folder.GetFolders(0);
            int n = subs.Count;
            for (int i = 1; i <= n; i++)
            {
                try { Walk(subs.Item(i), list, depth + 1); } catch { }
            }
        }
        catch { }
    }

    [ThreadStatic] static object? wsh;

    /// Destino e argumentos de um atalho .lnk (destino vazio para atalhos de apps da Store/MSI anunciados).
    public static (string target, string args)? Shortcut(string lnk)
    {
        try
        {
            if (wsh == null)
            {
                var t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null) return null;
                wsh = Activator.CreateInstance(t);
            }
            dynamic sh = wsh!;
            dynamic s = sh.CreateShortcut(lnk);
            string target = (string?)s.TargetPath ?? "";
            string args = (string?)s.Arguments ?? "";
            return (target, args);
        }
        catch { return null; }
    }

    /// Estado do BitLocker do disco do sistema pelo Shell (não precisa de administrador).
    /// 1 = ligado, 2 = desligado, 3 = criptografando, 4 = descriptografando, 5 = suspenso, 6 = ligado (bloqueado).
    public static int? BitLockerState(string drive)
    {
        try
        {
            var t = Type.GetTypeFromProgID("Shell.Application");
            if (t == null) return null;
            dynamic shell = Activator.CreateInstance(t)!;
            dynamic ns = shell.NameSpace(17); // Este Computador
            dynamic item = ns.ParseName(drive);
            object? v = item.ExtendedProperty("System.Volume.BitLockerProtection");
            return v == null ? null : Convert.ToInt32(v);
        }
        catch { return null; }
    }

    public static IEnumerable<string> Lnks(string dir, int maxDepth = 4)
    {
        var list = new List<string>();
        void Walk(string d, int depth)
        {
            if (depth > maxDepth) return;
            try
            {
                foreach (var f in Directory.EnumerateFiles(d, "*.lnk")) list.Add(f);
                foreach (var s in Directory.EnumerateDirectories(d)) Walk(s, depth + 1);
            }
            catch { }
        }
        if (Directory.Exists(dir)) Walk(dir, 0);
        return list;
    }
}
