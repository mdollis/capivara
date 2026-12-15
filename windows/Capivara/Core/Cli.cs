using System;
using System.IO;
using System.Linq;
using System.Text;

namespace Capivara;

/// Linha de comando: Capivara.exe --scan junk [--out arquivo.txt] [--folders "C:\a;C:\b"] [--min-size bytes]
public static class Cli
{
    public static string? Arg(string[] args, string name)
    {
        var i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    static void Write(string text, string? outFile)
    {
        if (outFile != null) File.WriteAllText(outFile, text, new UTF8Encoding(false));
        try
        {
            Native.AttachConsole(-1);
            Console.OutputEncoding = Encoding.UTF8;
            Console.Out.Write(text);
            Console.Out.Flush();
        }
        catch { }
    }

    public static void Fail(string message, string[] args) => Write("ERRO: " + message + Environment.NewLine, Arg(args, "--out"));

    public static int Scan(string[] args)
    {
        var kind = args.Length > 1 ? Modules.FromKey(args[1]) : null;
        if (kind == null)
        {
            Write("uso: Capivara.exe --scan <" + string.Join("|", Modules.All.Select(m => m.Key())) + "> [--out arquivo]\n", Arg(args, "--out"));
            return 2;
        }
        var opts = new ScanOptions();
        if (Arg(args, "--folders") is string folders) opts.DuplicateFolders = folders.Split(';', StringSplitOptions.RemoveEmptyEntries).ToList();
        if (Arg(args, "--min-size") is string ms && long.TryParse(ms, out var min)) opts.DuplicateMinSize = min;
        if (Arg(args, "--days") is string ds && int.TryParse(ds, out var days)) opts.UnusedDays = days;
        var started = DateTime.Now;
        var res = Scanner.Run(kind.Value, opts, Reporter.Silent);
        var sb = new StringBuilder();
        foreach (var f in res)
            sb.AppendLine($"[{f.Severity.Label()}] {f.Group} | {f.Title} | {(f.Size > 0 ? FS.Fmt(f.Size) : "-")} | {f.Detail} | {f.Path}");
        var total = res.Where(f => f.IsSelectable).Sum(f => f.Size);
        sb.AppendLine($"— {res.Count} itens, {FS.Fmt(total)} em itens removíveis, {(DateTime.Now - started).TotalSeconds:0.0}s");
        Write(sb.ToString(), Arg(args, "--out"));
        return 0;
    }
}
