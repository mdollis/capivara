using System.Windows;

namespace Capivara;

public partial class ResultWindow : Window
{
    public bool RetryAsAdmin { get; private set; }

    public ResultWindow(ActionReport report)
    {
        InitializeComponent();
        bool ok = report.Failures.Count == 0;
        Mark.Text = ok ? "" : "";
        Mark.Foreground = ok ? Severity.Ok.Brush() : Severity.Medium.Brush();
        Heading.Text = ok ? "Pronto" : "Concluído com pendências";
        var s = $"{report.Succeeded} {(report.Succeeded == 1 ? "item processado" : "itens processados")}";
        if (!ok)
        {
            s += $" • {report.Failures.Count} {(report.Failures.Count == 1 ? "falhou" : "falharam")}";
            if (report.NeedsAdmin) s += " (alguns precisam de administrador)";
            Width = 560;
            FailBox.Visibility = Visibility.Visible;
            Failures.ItemsSource = report.Failures;
        }
        Summary.Text = s;
        AdminButton.Visibility = report.NeedsAdmin ? Visibility.Visible : Visibility.Collapsed;
    }

    void Admin_Click(object sender, RoutedEventArgs e)
    {
        RetryAsAdmin = true;
        Close();
    }

    void Ok_Click(object sender, RoutedEventArgs e) => Close();
}
