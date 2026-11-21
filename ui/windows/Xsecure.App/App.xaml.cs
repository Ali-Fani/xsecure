// SPDX-License-Identifier: MIT

using Microsoft.UI.Xaml;
using Xsecure.App.Ipc;

namespace Xsecure.App;

public partial class App : Application
{
    private MainWindow? _window;

    public App()
    {
        InitializeComponent();
        // Before anything else, so a failure while building the window still reaches the log.
        Log.Initialize();
    }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        var cmdArgs = Environment.GetCommandLineArgs();
#if DEBUG
        // Headless check: hello + status, result on stdout and next to the exe, exit code 0/1.
        if (cmdArgs.Contains("--selftest"))
        {
            Log.Info("selftest: starting");
            var (ok, text) = await ServiceClient.Instance.QueryAsync();
            Log.Info($"selftest: ok={ok} result={text}");
            File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "selftest.txt"), text);
            Console.WriteLine(text);
            Environment.Exit(ok ? 0 : 1);
        }

        if (cmdArgs.Contains("--smoke-pages"))
        {
            Log.Info("smoke-pages: starting");
            Exception? unhandled = null;
            UnhandledException += (_, e) =>
            {
                unhandled ??= e.Exception;
                Log.Error("smoke-pages: unhandled exception", e.Exception);
                e.Handled = true;
            };

            try
            {
                _window = new MainWindow();
                _window.Activate();
                var (ok, report) = await _window.SmokeNavigateAllPagesAsync();
                if (unhandled is not null)
                {
                    ok = false;
                    report = $"unhandled {unhandled.GetType().Name}: {unhandled.Message}";
                }
                Log.Info($"smoke-pages: ok={ok} report={report}");
                File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "smoke-pages.txt"), report);
                _window.QuitForTest();
                Environment.Exit(ok ? 0 : 1);
            }
            catch (Exception ex)
            {
                Log.Error("smoke-pages: failed", ex);
                File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "smoke-pages.txt"), ex.ToString());
                _window?.QuitForTest();
                Environment.Exit(1);
            }
        }
#endif
        var minimized = cmdArgs.Contains("--minimized", StringComparer.OrdinalIgnoreCase);
        Log.Info($"launching the main window (minimized={minimized})");
        SystemProxy.Initialize();
        ServiceClient.Instance.Start();
        _window = new MainWindow();
        if (!minimized) _window.Activate();
    }
}
