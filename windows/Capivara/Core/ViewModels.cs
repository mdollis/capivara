using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;
using System.Windows;

namespace Capivara;

public static class Scanner
{
    public static List<Finding> Run(ModuleKind kind, ScanOptions opts, Reporter r) => kind switch
    {
        ModuleKind.Junk => JunkScanner.Scan(r),
        ModuleKind.Leftovers => LeftoverScanner.Scan(r),
        ModuleKind.UnusedApps => UnusedAppsScanner.Scan(opts.UnusedDays, r),
        ModuleKind.Duplicates => DuplicateScanner.Scan(opts.DuplicateFolders, opts.DuplicateMinSize, r),
        ModuleKind.Security => SecurityScanner.Scan(r),
        _ => ProcessScanner.Scan(r),
    };
}

public abstract class Observable : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected void Raise([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        Raise(name);
        return true;
    }
}

/// Cabeçalho de grupo na lista, com a caixa que marca/desmarca o grupo todo.
public sealed class GroupRow : Observable
{
    public string Name { get; }
    public List<Finding> Items { get; }
    readonly bool skipFirst;

    public GroupRow(string name, List<Finding> items, bool showSizes, bool duplicates)
    {
        Name = name;
        Items = items;
        skipFirst = duplicates;
        CountText = $"({items.Count})";
        SizeText = showSizes ? FS.Fmt(items.Sum(i => i.Size)) : "";
    }

    public string CountText { get; }
    public string SizeText { get; }

    /// Em duplicados, a caixa do grupo marca só as cópias (a primeira é a sugerida para manter).
    public IEnumerable<Finding> Selectable => Items.Where(i => i.IsSelectable).Skip(skipFirst ? 1 : 0);

    public bool ShowCheck => Selectable.Any();

    public bool IsChecked => Selectable.Any() && Selectable.All(i => i.IsSelected);

    public void Toggle()
    {
        bool target = !IsChecked;
        foreach (var f in Selectable.ToList()) f.IsSelected = target;
        Refresh();
    }

    public void Refresh() => Raise(nameof(IsChecked));
}

public sealed class ScanModel : Observable
{
    public ModuleKind Kind { get; }
    public ScanOptions Options { get; } = new();
    public List<Finding> Findings { get; private set; } = new();
    public ObservableCollection<object> Rows { get; private set; } = new();

    readonly Dictionary<Guid, GroupRow> groupOf = new();
    bool bulk;

    public ScanModel(ModuleKind kind) { Kind = kind; }

    public string Title => Kind.Title();
    public string Glyph => Kind.Glyph();
    public string Summary => Kind.Summary();
    public string ActionLabel => IsPerforming ? "Processando…" : Kind.ActionLabel();
    public bool IsSecurity => Kind.IsSecurity();
    public bool IsDuplicates => Kind == ModuleKind.Duplicates;
    public bool IsUnused => Kind == ModuleKind.UnusedApps;

    bool scanning;
    public bool IsScanning { get => scanning; private set { if (Set(ref scanning, value)) { Raise(nameof(ScanLabel)); RaiseState(); } } }
    public string ScanLabel => IsScanning ? "Puxando a capivara…" : "Puxar a capivara";

    string status = "";
    public string Status { get => status; private set => Set(ref status, value); }

    DateTime? lastScan;
    public DateTime? LastScan { get => lastScan; private set { if (Set(ref lastScan, value)) { Raise(nameof(LastScanText)); RaiseState(); } } }
    public string LastScanText => LastScan is DateTime d && !IsScanning ? "Última análise: " + d.ToString("HH:mm", FS.PtBr) : "";

    bool performing;
    public bool IsPerforming { get => performing; private set { if (Set(ref performing, value)) { Raise(nameof(ActionLabel)); Raise(nameof(CanAct)); } } }

    string search = "";
    public string Search { get => search; set { if (Set(ref search, value)) Rebuild(); } }

    bool onlyAlerts;
    public bool OnlyAlerts { get => onlyAlerts; set { if (Set(ref onlyAlerts, value)) Rebuild(); } }

    // Estados da área de conteúdo
    public bool ShowProgress => IsScanning;
    public bool ShowNeverScanned => !IsScanning && LastScan == null;
    public bool ShowClean => !IsScanning && LastScan != null && Findings.Count == 0;
    public bool ShowList => !IsScanning && Findings.Count > 0;

    void RaiseState()
    {
        Raise(nameof(ShowProgress)); Raise(nameof(ShowNeverScanned)); Raise(nameof(ShowClean)); Raise(nameof(ShowList));
        Raise(nameof(LastScanText)); Raise(nameof(CardResult)); Raise(nameof(CardResultBrush)); Raise(nameof(CanAct));
        Raise(nameof(Badge)); Raise(nameof(BadgeBrush));
    }

    public IEnumerable<Finding> Selected => Findings.Where(f => f.IsSelected);
    public int SelectedCount => Findings.Count(f => f.IsSelected);
    public long SelectedSize => Selected.Sum(f => f.Size);
    public string SelectionText => Kind.ShowsSizes() ? $"{SelectedCount} selecionados • {FS.Fmt(SelectedSize)}" : $"{SelectedCount} selecionados";
    public bool HasSelection => SelectedCount > 0;
    public bool CanAct => HasSelection && !IsScanning && !IsPerforming;

    public long TotalSize => Findings.Where(f => f.IsSelectable).Sum(f => f.Size);
    public int HighCount => Findings.Count(f => f.Severity == Severity.High);
    public int MediumCount => Findings.Count(f => f.Severity == Severity.Medium);

    /// Linha de resultado do cartão na visão geral.
    public string CardResult
    {
        get
        {
            if (IsScanning) return Status;
            if (LastScan == null) return "Ainda não analisado";
            if (Kind.IsSecurity())
            {
                if (HighCount + MediumCount == 0) return "✓ Nada preocupante encontrado";
                var parts = new List<string>();
                if (HighCount > 0) parts.Add($"{HighCount} alto");
                if (MediumCount > 0) parts.Add($"{MediumCount} médio");
                return "⚠ " + string.Join(" • ", parts);
            }
            var n = Findings.Count(f => f.IsSelectable);
            return n == 0 ? "Nada encontrado" : TotalSize > 0 ? $"{n} {(n == 1 ? "item" : "itens")} • {FS.Fmt(TotalSize)} recuperáveis" : $"{n} {(n == 1 ? "item encontrado" : "itens encontrados")}";
        }
    }

    /// Indicador ao lado do nome do módulo na barra lateral.
    public string Badge =>
        IsScanning ? "•••" : LastScan == null ? ""
        : Kind.IsSecurity() ? (HighCount + MediumCount > 0 ? (HighCount + MediumCount).ToString() : "✓")
        : Findings.Any(f => f.IsSelectable) ? FS.Fmt(TotalSize) : "✓";

    public System.Windows.Media.Brush BadgeBrush =>
        CardResultBrush ?? (Application.Current?.TryFindResource("TextFillColorSecondaryBrush") as System.Windows.Media.Brush)
        ?? System.Windows.Media.Brushes.Gray;

    public System.Windows.Media.Brush? CardResultBrush =>
        LastScan == null || IsScanning || !Kind.IsSecurity() ? null
        : HighCount > 0 ? Severity.High.Brush() : MediumCount > 0 ? Severity.Medium.Brush() : Severity.Ok.Brush();

    public async Task ScanAsync()
    {
        if (IsScanning) return;
        IsScanning = true;
        Findings = new();
        Rows.Clear();
        Status = "Iniciando…";
        Raise(nameof(CardResult));
        var opts = new ScanOptions
        {
            DuplicateFolders = Options.DuplicateFolders.ToList(),
            DuplicateMinSize = Options.DuplicateMinSize,
            UnusedDays = Options.UnusedDays,
        };
        var dispatcher = Application.Current.Dispatcher;
        var reporter = new Reporter(m => dispatcher.InvokeAsync(() => { Status = m; Raise(nameof(CardResult)); }));
        List<Finding> result;
        try { result = await Task.Run(() => Scanner.Run(Kind, opts, reporter)); }
        catch (Exception e)
        {
            result = new() { new Finding { Group = "Sobre esta análise", Title = "A análise foi interrompida por um erro", Detail = e.Message, Severity = Severity.Low } };
        }
        Load(result);
        LastScan = DateTime.Now;
        IsScanning = false;
        Status = "";
        RaiseState();
        RaiseSelection();
    }

    void Load(List<Finding> result)
    {
        bulk = true;
        foreach (var f in result)
        {
            f.ShowSeverity = Kind.IsSecurity() || f.Severity >= Severity.Low;
            f.SizeText = f.Size > 0 && (Kind.ShowsSizes() || Kind == ModuleKind.Processes) ? FS.Fmt(f.Size) : "";
            f.IsSelected = f.Preselected && f.IsSelectable;
            f.SelectionChanged = OnSelectionChanged;
        }
        bulk = false;
        Findings = result;
        Rebuild();
    }

    public IEnumerable<Finding> Visible => Findings.Where(f =>
        (!OnlyAlerts || f.Severity >= Severity.Low) &&
        (Search.Length == 0 || f.Title.Contains(Search, StringComparison.OrdinalIgnoreCase)
            || f.Detail.Contains(Search, StringComparison.OrdinalIgnoreCase)
            || (f.Path?.Contains(Search, StringComparison.OrdinalIgnoreCase) ?? false)));

    void Rebuild()
    {
        var order = new List<string>();
        var map = new Dictionary<string, List<Finding>>();
        foreach (var f in Visible)
        {
            if (!map.TryGetValue(f.Group, out var l)) { map[f.Group] = l = new(); order.Add(f.Group); }
            l.Add(f);
        }
        groupOf.Clear();
        var rows = new ObservableCollection<object>();
        foreach (var name in order)
        {
            var items = map[name];
            if (Kind.ShowsSizes() && Kind != ModuleKind.Duplicates) items = items.OrderByDescending(i => i.Size).ToList();
            else if (Kind == ModuleKind.Security) items = items.OrderByDescending(i => i.Severity).ToList();
            var g = new GroupRow(name, items, Kind.ShowsSizes(), Kind == ModuleKind.Duplicates);
            rows.Add(g);
            foreach (var i in items) { rows.Add(i); groupOf[i.Id] = g; }
        }
        Rows = rows;
        Raise(nameof(Rows));
    }

    void OnSelectionChanged(Finding f)
    {
        if (bulk) return;
        if (groupOf.TryGetValue(f.Id, out var g)) g.Refresh();
        RaiseSelection();
    }

    void RaiseSelection()
    {
        Raise(nameof(SelectedCount)); Raise(nameof(SelectionText)); Raise(nameof(HasSelection)); Raise(nameof(CanAct));
    }

    public void ToggleGroup(GroupRow g)
    {
        bulk = true;
        g.Toggle();
        bulk = false;
        RaiseSelection();
    }

    public void ClearSelection()
    {
        bulk = true;
        foreach (var f in Findings) f.IsSelected = false;
        bulk = false;
        foreach (var g in Rows.OfType<GroupRow>()) g.Refresh();
        RaiseSelection();
    }

    /// Age só sobre o que está visível: itens escondidos pelo filtro saem da seleção.
    public void PruneToVisible()
    {
        var visible = Visible.Select(f => f.Id).ToHashSet();
        bulk = true;
        foreach (var f in Findings) if (f.IsSelected && !visible.Contains(f.Id)) f.IsSelected = false;
        bulk = false;
        RaiseSelection();
    }

    /// Itens que serão processados. Em duplicados, nunca remove todas as cópias de um grupo:
    /// se todas estiverem marcadas, a sugerida para manter (a primeira) fica de fora.
    public List<Finding> ActionableSelection
    {
        get
        {
            var items = Selected.ToList();
            if (Kind == ModuleKind.Duplicates)
                foreach (var g in Findings.GroupBy(f => f.Group))
                    if (g.All(f => f.IsSelected)) items.Remove(g.First());
            return items;
        }
    }

    public async Task<ActionReport?> PerformSelectedAsync()
    {
        if (IsPerforming) return null;
        var items = ActionableSelection;
        if (items.Count == 0) return null;
        IsPerforming = true;
        var r = await Task.Run(() => Actions.Perform(items));
        Apply(r);
        IsPerforming = false;
        return new ActionReport { Title = Kind.ActionLabel(), Succeeded = r.Succeeded.Count, Failures = r.Failures };
    }

    public async Task<ActionReport?> RetryAsAdminAsync(List<ActionFailure> failures)
    {
        var items = failures.Where(f => f.NeedsAdmin).Select(f => f.Finding).ToList();
        if (items.Count == 0) return null;
        IsPerforming = true;
        var r = await Task.Run(() => Elevation.RunElevated(items));
        Apply(r);
        IsPerforming = false;
        return new ActionReport { Title = "Como administrador", Succeeded = r.Succeeded.Count, Failures = r.Failures };
    }

    void Apply(ActionResult r)
    {
        // Um processo pode aparecer em vários grupos: remove todas as linhas de um PID encerrado.
        var killed = Findings.Where(f => r.Succeeded.Contains(f.Id) && f.Action == ActionKind.KillProcess && f.Pid != null)
                             .Select(f => f.Pid!.Value).ToHashSet();
        Findings = Findings.Where(f => !r.Succeeded.Contains(f.Id) && !(f.Pid is int p && killed.Contains(p))).ToList();
        Rebuild();
        RaiseState();
        RaiseSelection();
    }
}

public sealed class AppState : Observable
{
    public Dictionary<ModuleKind, ScanModel> Models { get; } = Modules.All.ToDictionary(k => k, k => new ScanModel(k));
    public IEnumerable<ScanModel> All => Modules.All.Select(k => Models[k]);

    bool runningAll;
    public bool RunningAll { get => runningAll; private set { if (Set(ref runningAll, value)) Raise(nameof(ScanAllLabel)); } }
    public string ScanAllLabel => RunningAll ? "Puxando a capivara…" : "Puxar a capivara";

    public bool ShowAdminBanner => !Elevation.IsAdmin;

    public async Task ScanAllAsync()
    {
        if (RunningAll) return;
        RunningAll = true;
        foreach (var k in Modules.All.Where(k => k != ModuleKind.Duplicates)) await Models[k].ScanAsync();
        RunningAll = false;
    }
}
