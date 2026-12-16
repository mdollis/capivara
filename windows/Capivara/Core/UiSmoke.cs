using System;
using System.Collections.Generic;
using System.Windows.Controls;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace Capivara;

/// Abre as telas e salva imagens delas (usado pelo GitHub Actions): Capivara.exe --ui-smoke pasta
public static class UiSmoke
{
    public static async Task<int> Run(string[] args)
    {
        var dir = args.Length > 1 ? args[1] : Path.Combine(Path.GetTempPath(), "capivara-ui");
        Directory.CreateDirectory(dir);
        var state = new AppState();
        var w = new MainWindow(state) { Width = 1180, Height = 760, WindowStartupLocation = WindowStartupLocation.Manual, Left = 0, Top = 0 };
        w.Show();
        await Shot(w, dir, "01-visao-geral");
        int n = 2;
        foreach (var k in Modules.All)
        {
            w.Navigate(k);
            await Shot(w, dir, $"{n++:00}-{k.Key()}-vazio");
        }

        foreach (var k in new[] { ModuleKind.Junk, ModuleKind.Leftovers, ModuleKind.Security, ModuleKind.Processes, ModuleKind.UnusedApps })
        {
            w.Navigate(k);
            await state.Models[k].ScanAsync();
            await Shot(w, dir, $"{n++:00}-{k.Key()}-resultado");
        }
        w.Navigate(null);
        await Shot(w, dir, $"{n++:00}-visao-geral-depois");

        var junk = state.Models[ModuleKind.Junk];
        var items = junk.ActionableSelection.Take(6).ToList();
        if (items.Count == 0) items = junk.Findings.Where(f => f.IsSelectable).Take(3).ToList();
        if (items.Count > 0)
        {
            var c = new ConfirmWindow(junk, items) { Owner = w };
            c.Show();
            await Shot(c, dir, $"{n++:00}-confirmacao");
            c.Close();
        }
        var ok = new ResultWindow(new ActionReport { Succeeded = 5 }) { Owner = w };
        ok.Show();
        await Shot(ok, dir, $"{n++:00}-resultado-ok");
        ok.Close();
        var fail = new ResultWindow(new ActionReport
        {
            Succeeded = 3,
            Failures =
            {
                new ActionFailure { Finding = new Finding { Title = "Temporários do Windows" }, Reason = "Acesso negado a 12 arquivo(s).", NeedsAdmin = true },
                new ActionFailure { Finding = new Finding { Title = "Despejo de memória" }, Reason = @"C:\Windows\MEMORY.DMP: em uso por outro programa" },
            },
        }) { Owner = w };
        fail.Show();
        await Shot(fail, dir, $"{n++:00}-resultado-pendencias");
        fail.Close();
        var about = new AboutWindow { Owner = w };
        about.Show();
        await Shot(about, dir, $"{n++:00}-sobre");
        about.Close();

        // Tema escuro: além das imagens, nenhum texto pode ficar escuro (ilegível sobre o fundo escuro).
        Application.Current.ThemeMode = ThemeMode.Dark;
        w.UpdateLogo();
        var problems = new List<string>();
        w.Navigate(null);
        await Shot(w, dir, $"{n++:00}-escuro-visao-geral");
        problems.AddRange(DarkText(w, "visão geral"));
        foreach (var k in Modules.All)
        {
            w.Navigate(k);
            await Shot(w, dir, $"{n++:00}-escuro-{k.Key()}");
            problems.AddRange(DarkText(w, k.Key()));
        }
        var about2 = new AboutWindow { Owner = w };
        about2.Show();
        await Shot(about2, dir, $"{n++:00}-escuro-sobre");
        problems.AddRange(DarkText(about2, "sobre"));
        about2.Close();

        File.WriteAllLines(Path.Combine(dir, "contraste.txt"), problems.Count == 0 ? new[] { "OK" } : problems.Distinct());
        w.Close();
        return problems.Count == 0 ? 0 : 1;
    }

    /// Textos visíveis com cor escura demais para o tema escuro.
    static IEnumerable<string> DarkText(DependencyObject root, string where)
    {
        var stack = new Stack<DependencyObject>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var o = stack.Pop();
            if (o is TextBlock tb && tb.IsVisible && !string.IsNullOrWhiteSpace(tb.Text) && tb.Foreground is SolidColorBrush b)
            {
                var c = b.Color;
                double lum = (0.2126 * c.R + 0.7152 * c.G + 0.0722 * c.B) / 255.0;
                bool gray = Math.Max(c.R, Math.Max(c.G, c.B)) - Math.Min(c.R, Math.Min(c.G, c.B)) < 40;
                if (c.A > 128 && gray && lum < 0.35) yield return $"{where}: \"{tb.Text}\" com cor {c}";
            }
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(o); i++) stack.Push(VisualTreeHelper.GetChild(o, i));
        }
    }

    static async Task Shot(Window w, string dir, string name)
    {
        await Task.Delay(400);
        await w.Dispatcher.InvokeAsync(() => { }, DispatcherPriority.ApplicationIdle);
        w.UpdateLayout();
        if (w.Content is not FrameworkElement content) return;
        int width = (int)Math.Ceiling(content.ActualWidth), height = (int)Math.Ceiling(content.ActualHeight);
        if (width <= 0 || height <= 0) return;
        var bg = Application.Current.TryFindResource("ApplicationBackgroundBrush") as Brush
                 ?? (MainWindow.IsDark() ? new SolidColorBrush(Color.FromRgb(0x20, 0x20, 0x20)) : Brushes.White);
        var rtb = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        var dv = new DrawingVisual();
        using (var dc = dv.RenderOpen())
        {
            dc.DrawRectangle(bg, null, new Rect(0, 0, width, height));
            dc.DrawRectangle(new VisualBrush(content), null, new Rect(0, 0, width, height));
        }
        rtb.Render(dv);
        var enc = new PngBitmapEncoder();
        enc.Frames.Add(BitmapFrame.Create(rtb));
        using var fs = File.Create(Path.Combine(dir, name + ".png"));
        enc.Save(fs);
    }
}
