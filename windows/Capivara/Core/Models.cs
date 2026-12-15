using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;
using System.Windows.Media;

namespace Capivara;

public enum Severity { Ok = 0, Info = 1, Low = 2, Medium = 3, High = 4 }

public static class SeverityInfo
{
    static readonly Dictionary<Severity, SolidColorBrush> brushes = new()
    {
        [Severity.Ok] = Make(0x2E, 0xB8, 0x5C),
        [Severity.Info] = Make(0x3B, 0x82, 0xF6),
        [Severity.Low] = Make(0xE0, 0xB0, 0x10),
        [Severity.Medium] = Make(0xF0, 0x80, 0x20),
        [Severity.High] = Make(0xE5, 0x3E, 0x3E),
    };

    static SolidColorBrush Make(byte r, byte g, byte b)
    {
        var br = new SolidColorBrush(Color.FromRgb(r, g, b));
        br.Freeze();
        return br;
    }

    public static string Label(this Severity s) => s switch
    {
        Severity.Ok => "OK",
        Severity.Info => "Info",
        Severity.Low => "Baixo",
        Severity.Medium => "Médio",
        _ => "Alto",
    };

    /// Glifos da fonte Segoe Fluent Icons / Segoe MDL2 Assets.
    public static string Glyph(this Severity s) => s switch
    {
        Severity.Ok => "",
        Severity.Info => "",
        Severity.Low => "",
        Severity.Medium => "",
        _ => "",
    };

    public static SolidColorBrush Brush(this Severity s) => brushes[s];
}

public enum ActionKind
{
    None,
    /// Move para a Lixeira (reversível).
    Trash,
    /// Apaga o conteúdo de uma pasta de cache/temporários (o que estiver em uso fica).
    CleanFolder,
    EmptyRecycleBin,
    /// Abre o desinstalador do próprio programa.
    Uninstall,
    DisableStartup,
    KillProcess,
    RemoveRegistryKey,
    OpenUrl,
}

public enum StartupKind { RunValue, StartupFolder, ScheduledTask, Service }

public sealed class Finding : INotifyPropertyChanged
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Group { get; set; } = "";
    public string Title { get; set; } = "";
    public string Detail { get; set; } = "";
    public string? Path { get; set; }
    public List<string> ExtraPaths { get; set; } = new();
    public long Size { get; set; }
    public Severity Severity { get; set; } = Severity.Info;
    public ActionKind Action { get; set; } = ActionKind.None;
    public bool Preselected { get; set; }

    // Dados específicos de cada ação
    public int? Pid { get; set; }
    public long? ProcessStart { get; set; }
    public string? Url { get; set; }
    public StartupKind Startup { get; set; }
    public string? RegKey { get; set; }
    public string? RegValue { get; set; }
    public string? TaskPath { get; set; }
    public string? ServiceName { get; set; }
    public string? Command { get; set; }
    public int MinAgeHours { get; set; }

    [JsonIgnore] public bool IsSelectable => Action is not (ActionKind.None or ActionKind.OpenUrl);

    bool selected;
    [JsonIgnore]
    public bool IsSelected
    {
        get => selected;
        set
        {
            if (selected == value) return;
            selected = value;
            OnChanged();
            SelectionChanged?.Invoke(this);
        }
    }

    [JsonIgnore] public System.Action<Finding>? SelectionChanged;

    // Apresentação (preenchido pelo ScanModel)
    [JsonIgnore] public bool ShowSeverity { get; set; }
    [JsonIgnore] public string SizeText { get; set; } = "";
    [JsonIgnore] public string SeverityGlyph => Severity.Glyph();
    [JsonIgnore] public Brush SeverityBrush => Severity.Brush();
    [JsonIgnore] public string SeverityTip => "Risco: " + Severity.Label();
    [JsonIgnore] public bool HasDetail => Detail.Length > 0;
    [JsonIgnore] public bool HasPath => !string.IsNullOrEmpty(Path);
    [JsonIgnore] public bool CanReveal => HasPath && FS.Exists(Path!);
    [JsonIgnore] public bool IsOpenUrl => Action == ActionKind.OpenUrl && Url != null;

    public event PropertyChangedEventHandler? PropertyChanged;
    void OnChanged([CallerMemberName] string? n = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(n));
}

public sealed class ScanOptions
{
    public List<string> DuplicateFolders { get; set; } = new()
    {
        FS.Documents, FS.Downloads, FS.Desktop, FS.Pictures, FS.Videos, FS.Music,
    };
    public long DuplicateMinSize { get; set; } = 1_000_000;
    public int UnusedDays { get; set; } = 90;
}

public enum ModuleKind { Junk, Leftovers, UnusedApps, Duplicates, Security, Processes }

public static class Modules
{
    public static readonly ModuleKind[] All =
    {
        ModuleKind.Junk, ModuleKind.Leftovers, ModuleKind.UnusedApps, ModuleKind.Duplicates,
        ModuleKind.Security, ModuleKind.Processes,
    };

    public static string Key(this ModuleKind k) => k switch
    {
        ModuleKind.Junk => "junk",
        ModuleKind.Leftovers => "leftovers",
        ModuleKind.UnusedApps => "unusedApps",
        ModuleKind.Duplicates => "duplicates",
        ModuleKind.Security => "security",
        _ => "processes",
    };

    public static string Title(this ModuleKind k) => k switch
    {
        ModuleKind.Junk => "Lixo do sistema",
        ModuleKind.Leftovers => "Resíduos de instalação",
        ModuleKind.UnusedApps => "Programas sem uso",
        ModuleKind.Duplicates => "Arquivos duplicados",
        ModuleKind.Security => "Segurança e privacidade",
        _ => "Processos e rede",
    };

    public static string Glyph(this ModuleKind k) => k switch
    {
        ModuleKind.Junk => "",
        ModuleKind.Leftovers => "",
        ModuleKind.UnusedApps => "",
        ModuleKind.Duplicates => "",
        ModuleKind.Security => "",
        _ => "",
    };

    public static string Summary(this ModuleKind k) => k switch
    {
        ModuleKind.Junk => "Arquivos temporários, caches de apps e navegadores, relatórios de falhas, caches de desenvolvimento, instaladores esquecidos e a Lixeira.",
        ModuleKind.Leftovers => "Pastas de programas que já foram desinstalados, atalhos e itens de inicialização quebrados e entradas de desinstalação órfãs.",
        ModuleKind.UnusedApps => "Programas que não são abertos há muito tempo, com remoção pelo desinstalador do próprio programa.",
        ModuleKind.Duplicates => "Arquivos com conteúdo idêntico (SHA-256) nas pastas escolhidas.",
        ModuleKind.Security => "Proteções do Windows, itens de inicialização, câmera e microfone, extensões, proxy, certificados, espiões e acesso remoto.",
        _ => "O que está consumindo CPU e memória, conectado à internet, sem assinatura ou rodando de locais suspeitos.",
    };

    public static string ActionLabel(this ModuleKind k) => k switch
    {
        ModuleKind.Processes => "Encerrar selecionados",
        ModuleKind.Security => "Desativar/remover selecionados",
        ModuleKind.UnusedApps => "Desinstalar selecionados",
        _ => "Limpar selecionados",
    };

    public static bool ShowsSizes(this ModuleKind k) => k is not (ModuleKind.Security or ModuleKind.Processes);

    public static bool IsSecurity(this ModuleKind k) => k is ModuleKind.Security or ModuleKind.Processes;

    public static ModuleKind? FromKey(string s)
    {
        foreach (var k in All) if (string.Equals(k.Key(), s, StringComparison.OrdinalIgnoreCase)) return k;
        return null;
    }
}

/// Relator de progresso com limite de frequência, usado pelos scanners fora da thread da interface.
public sealed class Reporter
{
    readonly System.Action<string> handler;
    readonly object gate = new();
    DateTime last = DateTime.MinValue;

    public Reporter(System.Action<string> handler) => this.handler = handler;

    public static readonly Reporter Silent = new(_ => { });

    public void Report(string message, bool force = false)
    {
        bool should;
        lock (gate)
        {
            var now = DateTime.UtcNow;
            should = force || (now - last).TotalMilliseconds > 80;
            if (should) last = now;
        }
        if (should) handler(message);
    }
}

public sealed class ActionFailure
{
    public Finding Finding { get; set; } = new();
    public string Reason { get; set; } = "";
    public bool NeedsAdmin { get; set; }
}

public sealed class ActionResult
{
    public HashSet<Guid> Succeeded { get; set; } = new();
    public List<ActionFailure> Failures { get; set; } = new();
}

public sealed class ActionReport
{
    public string Title { get; set; } = "";
    public int Succeeded { get; set; }
    public List<ActionFailure> Failures { get; set; } = new();
    public bool NeedsAdmin => Failures.Exists(f => f.NeedsAdmin);
}
