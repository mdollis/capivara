using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;

namespace Capivara;

public static class ProcessScanner
{
    sealed class Proc
    {
        public int Pid;
        public string Name = "";
        public string? Path;
        public double Cpu;
        public long Mem;
        public int Session;
        public long? Start;
    }

    public static List<Finding> Scan(Reporter r)
    {
        r.Report("Listando processos…", true);
        var procs = Sample();
        r.Report("Mapeando conexões de rede…", true);
        var conns = Native.TcpConnections();
        var remotes = new Dictionary<int, HashSet<string>>();
        var listening = new Dictionary<int, List<string>>();
        foreach (var c in conns)
        {
            if (c.State == Native.TCP_ESTABLISHED)
            {
                if (c.Remote.StartsWith("127.") || c.Remote == "::1" || c.Remote == "0.0.0.0" || c.Remote == "::") continue;
                if (!remotes.TryGetValue(c.Pid, out var set)) remotes[c.Pid] = set = new();
                set.Add(c.Remote.Contains(':') ? $"[{c.Remote}]:{c.RemotePort}" : $"{c.Remote}:{c.RemotePort}");
            }
            else if (c.State == Native.TCP_LISTEN && (c.Local == "0.0.0.0" || c.Local == "::"))
            {
                if (!listening.TryGetValue(c.Pid, out var l)) listening[c.Pid] = l = new();
                if (!l.Contains("porta " + c.LocalPort)) l.Add("porta " + c.LocalPort);
            }
        }

        var alerts = new List<Finding>();
        var cpu = new List<(Finding f, double cpu)>();
        var mem = new List<Finding>();
        var net = new List<Finding>();
        int self = Environment.ProcessId;

        foreach (var p in procs)
        {
            if (p.Pid <= 4 || p.Pid == self) continue;
            r.Report("Analisando " + p.Name + "…");
            var sev = Severity.Ok;
            var reasons = new List<string>();
            void Raise(Severity s, string why) { if (s > sev) sev = s; reasons.Add(why); }

            var sign = p.Path != null ? Sign.Check(p.Path) : new SignInfo(SignKind.Unknown, "");
            remotes.TryGetValue(p.Pid, out var rem);
            listening.TryGetValue(p.Pid, out var lis);
            bool hasNet = (rem?.Count ?? 0) > 0;
            var loc = p.Path != null ? Heuristics.SuspiciousLocation(p.Path) : null;

            if (p.Path != null && !File.Exists(p.Path) && !Heuristics.OnMissingDrive(p.Path))
                Raise(Severity.High, "o executável foi apagado do disco depois de iniciar");
            switch (sign.Kind)
            {
                case SignKind.Unsigned: Raise(hasNet || loc != null ? Severity.High : Severity.Medium, "executável sem assinatura"); break;
                case SignKind.Invalid: Raise(Severity.High, "assinatura inválida"); break;
                case SignKind.Untrusted: Raise(loc != null ? Severity.High : Severity.Medium, "assinatura não confiável"); break;
            }
            if (loc != null) Raise(sign.Trusted ? Severity.Low : Severity.High, loc);
            if (p.Path != null && Heuristics.Masquerade(p.Path) is string masq) Raise(Severity.High, masq);
            if (!sign.IsMicrosoft)
            {
                var n = FS.Normalize(p.Name);
                var where = p.Name + " " + (p.Path != null ? Path.GetFileName(Path.GetDirectoryName(p.Path)) : "");
                if (Heuristics.Miners.FirstOrDefault(n.StartsWith) is string m) Raise(Severity.High, $"nome de minerador de criptomoeda ({m})");
                if (Heuristics.Match(where, Heuristics.Spyware) is string s) Raise(Severity.High, $"software de monitoramento/espionagem ({s})");
                if (Heuristics.Match(where, Heuristics.Malware) is string mw) Raise(Severity.High, $"nome associado a malware ({mw})");
                if (Heuristics.Match(where, Heuristics.RemoteAccess) is string ra) Raise(Severity.Medium, $"acesso remoto em execução ({ra})");
            }
            if (p.Cpu >= 40) Raise(sign.Trusted ? Severity.Low : Severity.High, $"CPU muito alta ({p.Cpu:0}%)");
            if (lis is { Count: > 0 } && !sign.Trusted)
                Raise(Severity.Medium, "aceita conexões da rede (" + string.Join(", ", lis.Take(3)) + ")");

            var detail = $"CPU {p.Cpu.ToString("0.0", FS.PtBr)}% • Memória {FS.Fmt(p.Mem)} • " + (p.Session == 0 ? "serviço do sistema" : "sessão do usuário")
                         + " • " + sign.Text;
            if (rem is { Count: > 0 }) detail += $" • {rem.Count} conexões: " + string.Join(", ", rem.OrderBy(x => x).Take(4));
            if (reasons.Count > 0) detail += " • ⚠ " + string.Join("; ", reasons);
            var title = $"{p.Name}  (PID {p.Pid})";
            // Processos essenciais do Windows não podem ser marcados para encerrar.
            bool critical = Heuristics.CriticalProcesses.Contains(p.Name) && (sign.IsMicrosoft || p.Path == null);

            Finding Make(string group) => new()
            {
                Group = group, Title = title, Detail = detail, Path = p.Path, Size = p.Mem, Severity = sev,
                Action = critical ? ActionKind.None : ActionKind.KillProcess, Pid = p.Pid, ProcessStart = p.Start,
            };
            if (sev >= Severity.Low) alerts.Add(Make("Processos com alertas"));
            if (hasNet) net.Add(Make("Conectados à internet agora"));
            cpu.Add((Make("Maior consumo de CPU"), p.Cpu));
            mem.Add(Make("Maior uso de memória"));
        }

        var o = new List<Finding>();
        o.AddRange(alerts.OrderByDescending(f => f.Severity));
        o.AddRange(cpu.OrderByDescending(x => x.cpu).Where(x => x.cpu >= 0.5).Take(15).Select(x => x.f));
        o.AddRange(mem.OrderByDescending(f => f.Size).Take(15));
        o.AddRange(net.OrderByDescending(f => f.Severity).ThenBy(f => f.Title));
        if (!Elevation.IsAdmin)
            o.Add(new Finding
            {
                Group = "Sobre esta análise", Title = "Alguns processos do sistema não puderam ser inspecionados",
                Detail = "Sem permissão de administrador o Windows esconde o caminho e o uso de CPU de alguns serviços. Reabra o Capivara como administrador para ver tudo.",
                Severity = Severity.Info,
            });
        return o;
    }

    /// Duas leituras com 1 segundo de intervalo para medir a CPU (como o Gerenciador de Tarefas).
    static List<Proc> Sample()
    {
        var first = new Dictionary<int, TimeSpan>();
        var all = Process.GetProcesses();
        foreach (var p in all)
        {
            try { first[p.Id] = p.TotalProcessorTime; } catch { }
        }
        var t0 = Stopwatch.StartNew();
        Thread.Sleep(1000);
        var elapsed = t0.Elapsed.TotalMilliseconds;
        var cores = Environment.ProcessorCount;
        var list = new List<Proc>();
        foreach (var p in all)
        {
            try
            {
                try { if (p.HasExited) continue; } catch { }
                var pr = new Proc { Pid = p.Id, Name = p.ProcessName, Session = p.SessionId };
                try { pr.Mem = p.WorkingSet64; } catch { }
                try { pr.Start = p.StartTime.ToFileTimeUtc(); } catch { }
                if (first.TryGetValue(p.Id, out var before))
                {
                    try
                    {
                        p.Refresh();
                        var delta = (p.TotalProcessorTime - before).TotalMilliseconds;
                        pr.Cpu = Math.Max(0, delta / (elapsed * cores) * 100);
                    }
                    catch { }
                }
                pr.Path = Native.ProcessPath(p.Id);
                list.Add(pr);
            }
            catch { }
            finally { p.Dispose(); }
        }
        return list;
    }
}
