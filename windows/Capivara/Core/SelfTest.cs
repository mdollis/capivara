using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using Microsoft.Win32;

namespace Capivara;

/// Testes das ações de verdade num Windows (usado pelo GitHub Actions): Capivara.exe --selftest pasta --out resultado.txt
public static class SelfTest
{
    static readonly StringBuilder log = new();
    static int failures;

    static void Check(string name, bool ok, string extra = "")
    {
        log.AppendLine($"{(ok ? "PASS" : "FAIL")} {name}{(extra.Length > 0 ? " — " + extra : "")}");
        if (!ok) failures++;
    }

    static void Try(string name, Action a)
    {
        try { a(); }
        catch (Exception e) { Check(name, false, e.GetType().Name + ": " + e.Message); }
    }

    public static int Run(string[] args)
    {
        var dir = args.Length > 1 ? args[1] : Path.Combine(Path.GetTempPath(), "capivara-selftest");
        Directory.CreateDirectory(dir);

        Try("Lixeira: move arquivo", () =>
        {
            var f = Path.Combine(dir, "lixo.txt");
            File.WriteAllText(f, "capivara");
            var r = Actions.Perform(new[] { new Finding { Title = "lixo", Path = f, Action = ActionKind.Trash } });
            Check("Lixeira: move arquivo", r.Succeeded.Count == 1 && !File.Exists(f), string.Join("; ", r.Failures.Select(x => x.Reason)));
        });

        Try("Proteção: recusa pasta Documentos", () =>
        {
            var r = Actions.Perform(new[] { new Finding { Title = "docs", Path = FS.Documents, Action = ActionKind.Trash } });
            Check("Proteção: recusa pasta Documentos", r.Failures.Count == 1 && Directory.Exists(FS.Documents));
            Check("Proteção: C:\\Windows\\System32", Safety.IsProtected(FS.System32) && Safety.IsProtected(Path.Combine(FS.System32, "drivers")));
            Check("Proteção: permite Windows\\Temp", !Safety.IsProtected(Path.Combine(FS.WinDir, "Temp", "x.tmp")));
        });

        Try("Limpar pasta: respeita idade", () =>
        {
            var c = Path.Combine(dir, "cache");
            Directory.CreateDirectory(Path.Combine(c, "sub"));
            var old = Path.Combine(c, "sub", "velho.bin");
            var fresh = Path.Combine(c, "novo.bin");
            File.WriteAllText(old, "x");
            File.WriteAllText(fresh, "y");
            File.SetLastWriteTime(old, DateTime.Now.AddDays(-3));
            var r = Actions.Perform(new[] { new Finding { Title = "cache", Path = c, Action = ActionKind.CleanFolder, MinAgeHours = 24 } });
            Check("Limpar pasta: respeita idade", r.Succeeded.Count == 1 && !File.Exists(old) && File.Exists(fresh) && Directory.Exists(c)
                  && !Directory.Exists(Path.Combine(c, "sub")));
        });

        Try("Duplicados", () =>
        {
            var d = Path.Combine(dir, "dups");
            Directory.CreateDirectory(d);
            var data = new byte[2_000_000];
            new Random(7).NextBytes(data);
            File.WriteAllBytes(Path.Combine(d, "original.bin"), data);
            File.WriteAllBytes(Path.Combine(d, "copia.bin"), data);
            var other = (byte[])data.Clone();
            other[^1] ^= 0xFF;
            File.WriteAllBytes(Path.Combine(d, "diferente.bin"), other);
            Capivara.Run.Exe("cmd.exe", $"/c mklink /H \"{Path.Combine(d, "link.bin")}\" \"{Path.Combine(d, "original.bin")}\"");
            var res = DuplicateScanner.Scan(new List<string> { d }, 1_000_000, Reporter.Silent);
            var groups = res.GroupBy(f => f.Group).ToList();
            var diag = string.Join("; ", new DirectoryInfo(d).GetFiles().Select(f => $"{f.Name} {f.Length} {f.Attributes}"))
                       + $" | pasta {d} | achados: " + string.Join(", ", res.Select(f => f.Title))
                       + $" | hash: {DuplicateScanner.Hash(Path.Combine(d, "original.bin"), 65_536)?[..8]}";
            Check("Duplicados: um grupo com 2 cópias (link físico não conta)", groups.Count == 1 && groups[0].Count() == 2, diag);
            Check("Duplicados: só a cópia vem marcada", res.Count(f => f.Preselected) == 1);
        });

        Try("Inicialização: valor Run quebrado", () =>
        {
            const string key = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
            using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run")) k.SetValue("CapivaraSelfTest", @"""C:\Nao\Existe\fantasma.exe"" --oculto");
            var item = Startup.All().FirstOrDefault(s => s.RegValue == "CapivaraSelfTest");
            Check("Inicialização: encontra o valor Run", item != null && item.Exe != null && Heuristics.IsMissing(item.Exe), item?.Exe ?? "não achou");
            var before = Directory.Exists(FS.BackupDir) ? Directory.GetFiles(FS.BackupDir).Length : 0;
            var r = Actions.Perform(new[] { new Finding { Title = "x", Action = ActionKind.DisableStartup, Startup = StartupKind.RunValue, RegKey = key, RegValue = "CapivaraSelfTest" } });
            using var after = Reg.Open(key);
            var backups = Directory.GetFiles(FS.BackupDir);
            Check("Inicialização: remove com backup .reg", r.Succeeded.Count == 1 && after?.GetValue("CapivaraSelfTest") == null && backups.Length == before + 1);
            var text = File.ReadAllText(backups.OrderBy(File.GetLastWriteTime).Last());
            Check("Inicialização: backup restaurável", text.Contains("Windows Registry Editor Version 5.00") && text.Contains("CapivaraSelfTest"));
        });

        Try("Registro: remove chave com backup", () =>
        {
            const string key = @"HKCU\Software\CapivaraSelfTest";
            using (var k = Registry.CurrentUser.CreateSubKey(@"Software\CapivaraSelfTest\Sub")) k.SetValue("a", "b");
            var r = Actions.Perform(new[] { new Finding { Title = "x", Action = ActionKind.RemoveRegistryKey, RegKey = key } });
            Check("Registro: remove chave com backup", r.Succeeded.Count == 1 && Reg.Open(key) == null, string.Join("; ", r.Failures.Select(x => x.Reason)));
        });

        Try("Processos", () =>
        {
            var p = Process.Start(new ProcessStartInfo("ping.exe", "-n 60 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
            var path = Native.ProcessPath(p.Id);
            // PID reaproveitado (horário de início diferente): não pode encerrar.
            var wrong = new Finding { Title = "x", Action = ActionKind.KillProcess, Pid = p.Id, Path = path, ProcessStart = 12345 };
            Actions.Perform(new[] { wrong });
            Check("Processos: não encerra PID reaproveitado", !p.HasExited);
            var right = new Finding { Title = "x", Action = ActionKind.KillProcess, Pid = p.Id, Path = path, ProcessStart = p.StartTime.ToFileTimeUtc() };
            var r = Actions.Perform(new[] { right });
            p.WaitForExit(5000);
            Check("Processos: encerra o processo certo", r.Succeeded.Count == 1 && p.HasExited);
        });

        Try("Assinaturas", () =>
        {
            var notepad = Sign.Check(Path.Combine(FS.System32, "notepad.exe"));
            Check("Assinaturas: notepad é da Microsoft/Windows", notepad.IsMicrosoft, notepad.Text);
            var self = Sign.Check(Environment.ProcessPath);
            Check("Assinaturas: o próprio Capivara (sem assinatura) é detectado", self.Kind == SignKind.Unsigned, self.Text);
        });

        Try("Heurísticas", () =>
        {
            Check("Heurísticas: PowerShell codificado", Heuristics.DangerousCommand("powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=") != null);
            Check("Heurísticas: comando comum não é alerta", Heuristics.DangerousCommand(@"""C:\Program Files\App\app.exe"" --minimized") == null);
            Check("Heurísticas: caminho sem aspas com espaço",
                  Heuristics.ExePath(@"C:\Program Files\Foo Bar\foo.exe /background") == @"C:\Program Files\Foo Bar\foo.exe");
            Check("Heurísticas: resolve rundll32", Heuristics.ExePath("rundll32.exe shell32.dll,Control_RunDLL")?.EndsWith("rundll32.exe", StringComparison.OrdinalIgnoreCase) == true);
            Check("Heurísticas: falso svchost", Heuristics.Masquerade(@"C:\Users\Public\svchost.exe") != null && Heuristics.Masquerade(Path.Combine(FS.System32, "svchost.exe")) == null);
            Check("Heurísticas: local suspeito", Heuristics.SuspiciousLocation(Path.Combine(FS.Temp, "x.exe")) != null);
        });

        Try("Lixeira: consulta", () => Check("Lixeira: consulta tamanho", Native.RecycleBinInfo() != null));

        foreach (var k in Modules.All)
        {
            Try("Análise " + k.Key(), () =>
            {
                var sw = Stopwatch.StartNew();
                var res = Scanner.Run(k, new ScanOptions(), Reporter.Silent);
                Check($"Análise {k.Key()} roda sem erro", true, $"{res.Count} itens em {sw.Elapsed.TotalSeconds:0.0}s");
            });
        }

        log.AppendLine(failures == 0 ? "OK: todos os testes passaram" : $"FALHAS: {failures}");
        var outFile = Cli.Arg(args, "--out");
        if (outFile != null) File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(false));
        return failures == 0 ? 0 : 1;
    }
}
