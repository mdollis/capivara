using System;
using System.Reflection;
using System.Windows;
using System.Windows.Media.Imaging;
using System.Windows.Navigation;

namespace Capivara;

public partial class AboutWindow : Window
{
    public AboutWindow()
    {
        InitializeComponent();
        var v = Assembly.GetExecutingAssembly().GetName().Version;
        Version.Text = v == null ? "" : $"Versão {v.Major}.{v.Minor}" + (v.Build > 0 ? $".{v.Build}" : "");
        Logo.Source = new BitmapImage(new Uri($"pack://application:,,,/Assets/{(MainWindow.IsDark() ? "avni-logo-escuro.png" : "avni-logo-claro.png")}"));
        Copyright.Text = $"© {DateTime.Now.Year} Avni. Todos os direitos reservados.";
    }

    void Link_Navigate(object sender, RequestNavigateEventArgs e)
    {
        ModuleView.Open(e.Uri.AbsoluteUri);
        e.Handled = true;
    }

    void Ok_Click(object sender, RoutedEventArgs e) => Close();
}
