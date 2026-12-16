using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

namespace Capivara;

public partial class MainWindow : Window
{
    public AppState State { get; }
    readonly OverviewView overview;
    readonly Dictionary<ModuleKind, ModuleView> views = new();
    readonly Dictionary<ModuleKind, ListBoxItem> items = new();
    ListBoxItem overviewItem = null!;

    public MainWindow(AppState state)
    {
        State = state;
        InitializeComponent();
        overview = new OverviewView(state, Navigate);
        BuildNav();
        UpdateLogo();
        SystemEvents.UserPreferenceChanged += (_, _) => Dispatcher.InvokeAsync(UpdateLogo);
        Nav.SelectedItem = overviewItem;
    }

    public static bool IsDark()
    {
        var mode = Application.Current?.ThemeMode;
        if (mode == ThemeMode.Dark) return true;
        if (mode == ThemeMode.Light) return false;
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return k?.GetValue("AppsUseLightTheme") is int v && v == 0;
        }
        catch { return false; }
    }

    public void UpdateLogo()
    {
        var name = IsDark() ? "avni-logo-escuro.png" : "avni-logo-claro.png";
        AvniLogo.Source = new BitmapImage(new Uri($"pack://application:,,,/Assets/{name}"));
    }

    static TextBlock GlyphBlock(string glyph) => new() { Text = glyph, Style = (Style)Application.Current.FindResource("Icon"), Width = 24, FontSize = 16 };

    static ListBoxItem Header(string text) => new()
    {
        Content = new TextBlock { Text = text, FontSize = 12, FontWeight = FontWeights.SemiBold, Margin = new Thickness(4, 14, 0, 4), Style = (Style)Application.Current.FindResource("Secondary") },
        IsEnabled = false, Focusable = false,
    };

    void BuildNav()
    {
        overviewItem = new ListBoxItem { Tag = "overview", Padding = new Thickness(8, 8, 8, 8) };
        var ov = new StackPanel { Orientation = Orientation.Horizontal };
        ov.Children.Add(GlyphBlock(""));
        ov.Children.Add(new TextBlock { Text = "Visão geral", Margin = new Thickness(6, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center });
        overviewItem.Content = ov;
        Nav.Items.Add(overviewItem);

        Nav.Items.Add(Header("Limpeza"));
        foreach (var k in new[] { ModuleKind.Junk, ModuleKind.Leftovers, ModuleKind.UnusedApps, ModuleKind.Duplicates }) AddModule(k);
        Nav.Items.Add(Header("Segurança"));
        foreach (var k in new[] { ModuleKind.Security, ModuleKind.Processes }) AddModule(k);
    }

    void AddModule(ModuleKind k)
    {
        var m = State.Models[k];
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.Children.Add(GlyphBlock(k.Glyph()));
        var title = new TextBlock { Text = k.Title(), Margin = new Thickness(6, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
        Grid.SetColumn(title, 1);
        g.Children.Add(title);
        var badge = new TextBlock { FontSize = 11, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 0, 0), DataContext = m };
        badge.SetBinding(TextBlock.TextProperty, new Binding(nameof(ScanModel.Badge)));
        ListBoxItem? owner = null;
        void Paint()
        {
            if (owner?.IsSelected == true) badge.ClearValue(TextBlock.ForegroundProperty); // mesma cor do texto do item selecionado
            else if (m.BadgeBrush is { } b) badge.Foreground = b;
            else badge.SetResourceReference(TextBlock.ForegroundProperty, "TextFillColorSecondaryBrush");
        }
        Paint();
        m.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(ScanModel.BadgeBrush)) Paint(); };
        Grid.SetColumn(badge, 2);
        g.Children.Add(badge);
        var item = new ListBoxItem { Content = g, Tag = k, Padding = new Thickness(8, 8, 8, 8), HorizontalContentAlignment = HorizontalAlignment.Stretch };
        owner = item;
        item.Selected += (_, _) => Paint();
        item.Unselected += (_, _) => Paint();
        Paint();
        items[k] = item;
        Nav.Items.Add(item);
    }

    public void Navigate(ModuleKind? k)
    {
        Nav.SelectedItem = k is ModuleKind kind ? items[kind] : overviewItem;
    }

    void Nav_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Nav.SelectedItem is not ListBoxItem item) return;
        if (item.Tag is ModuleKind k)
        {
            if (!views.TryGetValue(k, out var v)) views[k] = v = new ModuleView(State.Models[k], this);
            Host.Content = v;
        }
        else Host.Content = overview;
    }

    void About_Click(object sender, RoutedEventArgs e) => new AboutWindow { Owner = this }.ShowDialog();
}
