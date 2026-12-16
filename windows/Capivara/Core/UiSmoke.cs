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

    /// Textos visíveis com pouco contraste em relação ao fundo de verdade (o primeiro fundo opaco acima deles).
    static IEnumerable<string> DarkText(DependencyObject root, string where)
    {
        var stack = new Stack<DependencyObject>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var o = stack.Pop();
            if (o is TextBlock tb && tb.IsVisible && !string.IsNullOrWhiteSpace(tb.Text) && tb.Foreground is SolidColorBrush b && b.Color.A > 128)
            {
                var bg = BackgroundOf(tb);
                var ratio = Contrast(Blend(b.Color, bg), bg);
                if (ratio < 3) yield return $"{where}: \"{tb.Text}\" cor {b.Color} sobre {bg} (contraste {ratio:0.0})";
            }
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(o); i++) stack.Push(VisualTreeHelper.GetChild(o, i));
        }
    }

    static Color BackgroundOf(DependencyObject o)
    {
        for (var p = VisualTreeHelper.GetParent(o); p != null; p = VisualTreeHelper.GetParent(p))
        {
            var brush = p switch
            {
                Border bd => bd.Background,
                Panel pn => pn.Background,
                Control c => c.Background,
                _ => null,
            };
            if (brush is SolidColorBrush s && s.Color.A > 200) return s.Color;
        }
        return MainWindow.IsDark() || Application.Current.ThemeMode == ThemeMode.Dark ? Color.FromRgb(0x20, 0x20, 0x20) : Colors.White;
    }

    static Color Blend(Color fg, Color bg)
    {
        double a = fg.A / 255.0;
        return Color.FromRgb((byte)(fg.R * a + bg.R * (1 - a)), (byte)(fg.G * a + bg.G * (1 - a)), (byte)(fg.B * a + bg.B * (1 - a)));
    }

    static double Lum(Color c)
    {
        static double ch(byte v) { var x = v / 255.0; return x <= 0.03928 ? x / 12.92 : Math.Pow((x + 0.055) / 1.055, 2.4); }
        return 0.2126 * ch(c.R) + 0.7152 * ch(c.G) + 0.0722 * ch(c.B);
    }

    static double Contrast(Color a, Color b)
    {
        double la = Lum(a), lb = Lum(b);
        return (Math.Max(la, lb) + 0.05) / (Math.Min(la, lb) + 0.05);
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
