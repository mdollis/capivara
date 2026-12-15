using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Microsoft.Win32;

namespace Capivara;

public partial class ModuleView : UserControl
{
    readonly ScanModel model;
    readonly Window owner;

    static readonly (string label, long bytes)[] sizes =
    {
        ("100 KB", 100_000), ("1 MB", 1_000_000), ("10 MB", 10_000_000), ("100 MB", 100_000_000),
    };
    static readonly int[] dayOptions = { 30, 60, 90, 180, 365 };

    public ModuleView(ScanModel model, Window owner)
    {
        this.model = model;
        this.owner = owner;
        DataContext = model;
        InitializeComponent();
        if (model.IsSecurity) ActButton.Background = (System.Windows.Media.Brush)FindResource("DangerBrush");

        foreach (var (label, _) in sizes) MinSize.Items.Add(label);
        MinSize.SelectedIndex = Array.FindIndex(sizes, s => s.bytes == model.Options.DuplicateMinSize);
        foreach (var d in dayOptions) Days.Items.Add($"{d} dias");
        Days.SelectedIndex = Array.IndexOf(dayOptions, model.Options.UnusedDays);
        BuildChips();
    }

    async void Scan_Click(object sender, RoutedEventArgs e) => await model.ScanAsync();

    // ---- Opções ------------------------------------------------------------------------------

    void BuildChips()
    {
        FolderChips.Children.Clear();
        foreach (var f in model.Options.DuplicateFolders)
        {
            var chip = new Border
            {
                CornerRadius = new CornerRadius(12), Padding = new Thickness(10, 3, 4, 3), Margin = new Thickness(0, 2, 6, 2),
                Background = (System.Windows.Media.Brush?)TryFindResource("SubtleFillColorSecondaryBrush"),
            };
            var sp = new StackPanel { Orientation = Orientation.Horizontal };
            sp.Children.Add(new TextBlock { Text = Path.GetFileName(f.TrimEnd('\\')) is { Length: > 0 } n ? n : f, ToolTip = f, VerticalAlignment = VerticalAlignment.Center, FontSize = 12 });
            var x = new Button { Style = (Style)FindResource("PlainButton"), Margin = new Thickness(4, 0, 0, 0), Padding = new Thickness(3), Tag = f, ToolTip = "Remover" };
            x.Content = new TextBlock { Text = "", Style = (Style)FindResource("Icon"), FontSize = 9 };
            x.Click += (_, _) => { model.Options.DuplicateFolders.Remove(f); BuildChips(); };
            sp.Children.Add(x);
            chip.Child = sp;
            FolderChips.Children.Add(chip);
        }
    }

    void AddFolder_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Escolha uma pasta para procurar duplicados", Multiselect = true };
        if (dlg.ShowDialog(owner) != true) return;
        foreach (var f in dlg.FolderNames)
            if (!model.Options.DuplicateFolders.Contains(f, StringComparer.OrdinalIgnoreCase)) model.Options.DuplicateFolders.Add(f);
        BuildChips();
    }

    void MinSize_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (MinSize.SelectedIndex >= 0) model.Options.DuplicateMinSize = sizes[MinSize.SelectedIndex].bytes;
    }

    void Days_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (Days.SelectedIndex >= 0) model.Options.UnusedDays = dayOptions[Days.SelectedIndex];
    }

    // ---- Lista -------------------------------------------------------------------------------

    void GroupCheck_Down(object sender, MouseButtonEventArgs e)
    {
        e.Handled = true;
        if ((sender as FrameworkElement)?.DataContext is GroupRow g) model.ToggleGroup(g);
    }

    void GroupCheck_Key(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Space) return;
        e.Handled = true;
        if ((sender as FrameworkElement)?.DataContext is GroupRow g) model.ToggleGroup(g);
    }

    static Finding? FindingOf(object sender) => (sender as FrameworkElement)?.DataContext as Finding;

    void Reveal_Click(object sender, RoutedEventArgs e)
    {
        if (FindingOf(sender)?.Path is string p && FS.Exists(p))
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{p}\"") { UseShellExecute = true });
    }

    void CopyPath_Click(object sender, RoutedEventArgs e)
    {
        if (FindingOf(sender)?.Path is string p) Clipboard.SetText(p);
    }

    void Search_Click(object sender, RoutedEventArgs e)
    {
        if (FindingOf(sender) is Finding f)
            Open("https://duckduckgo.com/?q=" + Uri.EscapeDataString(f.Title + " windows"));
    }

    void OpenUrl_Click(object sender, RoutedEventArgs e)
    {
        if (FindingOf(sender)?.Url is string u) Open(u);
    }

    public static void Open(string url)
    {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
    }

    // ---- Ações -------------------------------------------------------------------------------

    void ClearSelection_Click(object sender, RoutedEventArgs e) => model.ClearSelection();

    async void Act_Click(object sender, RoutedEventArgs e)
    {
        model.PruneToVisible();
        var items = model.ActionableSelection;
        if (items.Count == 0) return;
        var confirm = new ConfirmWindow(model, items) { Owner = owner };
        if (confirm.ShowDialog() != true) return;
        var report = await model.PerformSelectedAsync();
        while (report != null)
        {
            var result = new ResultWindow(report) { Owner = owner };
            result.ShowDialog();
            if (!result.RetryAsAdmin) break;
            report = await model.RetryAsAdminAsync(report.Failures);
        }
    }
}
