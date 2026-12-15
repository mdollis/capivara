using System;
using System.Linq;
using System.Windows;

namespace Capivara;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var args = e.Args;
        var first = args.FirstOrDefault() ?? "";
        try
        {
            switch (first)
            {
                case "--admin-run":
                    Shutdown(Elevation.AdminMain(args));
                    return;
                case "--scan":
                    Shutdown(Cli.Scan(args));
                    return;
                case "--selftest":
                    Shutdown(SelfTest.Run(args));
                    return;
                case "--ui-smoke":
                    Shutdown(await UiSmoke.Run(args));
                    return;
            }
        }
        catch (Exception ex)
        {
            Cli.Fail(ex.ToString(), args);
            Shutdown(1);
            return;
        }

        var w = new MainWindow(new AppState());
        w.Closed += (_, _) => Shutdown();
        w.Show();
    }
}
