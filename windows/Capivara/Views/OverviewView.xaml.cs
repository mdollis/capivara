using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;

namespace Capivara;

public partial class OverviewView : UserControl
{
    readonly AppState state;
    readonly Action<ModuleKind?> navigate;

    public OverviewView(AppState state, Action<ModuleKind?> navigate)
    {
        this.state = state;
        this.navigate = navigate;
        DataContext = state;
        InitializeComponent();
    }

    async void ScanAll_Click(object sender, RoutedEventArgs e) => await state.ScanAllAsync();

    void Card_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is ScanModel m) navigate(m.Kind);
    }

    void Elevate_Click(object sender, RoutedEventArgs e)
    {
        if (Elevation.RestartElevated()) Application.Current.Shutdown();
    }

    void Cards_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        var grid = FindChild<UniformGrid>(Cards);
        if (grid != null) grid.Columns = Math.Max(1, Math.Min(3, (int)(Cards.ActualWidth / 300)));
    }

    static T? FindChild<T>(DependencyObject root) where T : DependencyObject
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var c = VisualTreeHelper.GetChild(root, i);
            if (c is T t) return t;
            if (FindChild<T>(c) is T found) return found;
        }
        return null;
    }
}
