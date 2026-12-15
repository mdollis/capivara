using System.Collections.Generic;
using System.Linq;
using System.Windows;

namespace Capivara;

public partial class ConfirmWindow : Window
{
    public sealed record Row(string Title, string SizeText, List<string> Lines);

    public ConfirmWindow(ScanModel model, List<Finding> items)
    {
        InitializeComponent();
        Heading.Text = "Confirmar: " + model.Kind.ActionLabel().ToLowerInvariant();
        Explanation.Text = model.Kind switch
        {
            ModuleKind.Processes => "Os processos serão encerrados. Trabalho não salvo nesses programas pode ser perdido. Processos do sistema podem pedir administrador.",
            ModuleKind.Security => "Itens de inicialização serão desativados (com backup .reg quando forem do registro) e arquivos irão para a Lixeira. Itens do sistema pedem administrador.",
            ModuleKind.UnusedApps => "O desinstalador de cada programa será aberto, um de cada vez. Siga as instruções dele até o fim.",
            _ => "Arquivos irão para a Lixeira (dá para restaurar). Pastas de cache e temporários têm o conteúdo apagado — os programas recriam o que precisarem. Itens do sistema podem pedir administrador.",
        };
        Items.ItemsSource = items.Select(f => new Row(f.Title, f.Size > 0 ? FS.Fmt(f.Size) : "", Actions.Describe(f))).ToList();
        var total = $"{items.Count} {(items.Count == 1 ? "item" : "itens")}";
        if (model.Kind.ShowsSizes()) total += " • " + FS.Fmt(items.Sum(f => f.Size));
        Total.Text = total;
    }

    void Confirm_Click(object sender, RoutedEventArgs e) => DialogResult = true;
}
