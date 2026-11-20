// SPDX-License-Identifier: MIT

using Microsoft.UI.Xaml;

namespace Xsecure.App;

public partial class App : Application
{
    private Window? _window;

    public App() => InitializeComponent();

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
#if DEBUG
        // Headless check: hello + status, result on stdout and next to the exe, exit code 0/1.
        if (Environment.GetCommandLineArgs().Contains("--selftest"))
        {
            var (ok, text) = await Ipc.PipeClient.QueryAsync();
            File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "selftest.txt"), text);
            Console.WriteLine(text);
            Environment.Exit(ok ? 0 : 1);
        }
#endif
        _window = new MainWindow();
        _window.Activate();
    }
}
