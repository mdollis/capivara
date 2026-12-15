using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

namespace Capivara;

public static class Elevation
{
    public static readonly bool IsAdmin = Check();

    static bool Check()
    {
        try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }

    /// Reabre o Capivara como administrador (o Windows mostra o pedido de permissão).
    public static bool RestartElevated()
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            return true;
        }
        catch (Win32Exception) { return false; }
    }

    sealed class AdminOutput
    {
        public List<Guid> Succeeded { get; set; } = new();
        public Dictionary<Guid, string> Failures { get; set; } = new();
    }

    static string Hash(string file) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file)));

    /// Roda as ações numa cópia do Capivara com permissão de administrador (um único pedido para o lote).
    public static ActionResult RunElevated(List<Finding> items)
    {
        var result = new ActionResult();
        var dir = Path.Combine(Path.GetTempPath(), "Capivara");
        Directory.CreateDirectory(dir);
        var input = Path.Combine(dir, $"admin-{Guid.NewGuid():N}.json");
        var output = input + ".out";
        File.WriteAllText(input, JsonSerializer.Serialize(items));
        try
        {
            // O hash vai na linha de comando: se outro programa alterar o arquivo, a cópia elevada recusa.
            var psi = new ProcessStartInfo(Environment.ProcessPath!, $"--admin-run \"{input}\" \"{output}\" {Hash(input)}")
            {
                UseShellExecute = true,
                Verb = "runas",
            };
            using var p = Process.Start(psi);
            p?.WaitForExit();
            var o = File.Exists(output) ? JsonSerializer.Deserialize<AdminOutput>(File.ReadAllText(output)) : null;
            if (o == null)
            {
                foreach (var f in items) result.Failures.Add(new ActionFailure { Finding = f, Reason = "A execução como administrador não retornou resultado." });
                return result;
            }
            foreach (var f in items)
            {
                if (o.Succeeded.Contains(f.Id)) result.Succeeded.Add(f.Id);
                else result.Failures.Add(new ActionFailure { Finding = f, Reason = o.Failures.TryGetValue(f.Id, out var why) ? why : "Não concluído." });
            }
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            foreach (var f in items) result.Failures.Add(new ActionFailure { Finding = f, Reason = "Cancelado: a permissão de administrador não foi concedida." });
        }
        finally
        {
            try { File.Delete(input); } catch { }
            try { File.Delete(output); } catch { }
        }
        return result;
    }

    /// Ponto de entrada da cópia elevada: --admin-run entrada saida hash
    public static int AdminMain(string[] args)
    {
        if (args.Length < 4) return 2;
        var input = args[1];
        var output = args[2];
        if (!File.Exists(input) || !string.Equals(Hash(input), args[3], StringComparison.OrdinalIgnoreCase)) return 3;
        var items = JsonSerializer.Deserialize<List<Finding>>(File.ReadAllText(input)) ?? new();
        var r = Actions.Perform(items);
        var o = new AdminOutput { Succeeded = r.Succeeded.ToList() };
        foreach (var f in r.Failures) o.Failures[f.Finding.Id] = f.Reason;
        File.WriteAllText(output, JsonSerializer.Serialize(o));
        return 0;
    }
}
