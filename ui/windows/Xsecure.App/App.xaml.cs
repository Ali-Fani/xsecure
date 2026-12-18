// SPDX-License-Identifier: MIT

using System.Threading;
using Microsoft.UI.Xaml;
using Xsecure.App.Ipc;

namespace Xsecure.App;

public partial class App : Application
{
    private MainWindow? _window;

    // Held for the process lifetime; releasing it would let a second copy start.
    private static Mutex? _singleInstanceMutex;
    private const string SingleInstanceMutexName = @"Local\xsecure-ui-single-instance";
    internal const string QuitEventName = @"Local\xsecure-ui-quit";

    // Per-session name, so one copy runs per logged-on user. Returns false when another copy owns it.
    private static bool AcquireSingleInstance()
    {
        _singleInstanceMutex = new Mutex(initiallyOwned: false, name: SingleInstanceMutexName);
        try
        {
            return _singleInstanceMutex.WaitOne(0);
        }
        catch (AbandonedMutexException)
        {
            // The previous owner died without releasing it; we now own it.
            return true;
        }
    }

    private static void SignalRunningInstanceToQuit()
    {
        try
        {
            if (EventWaitHandle.TryOpenExisting(QuitEventName, out var quitEvent))
            {
                using (quitEvent) quitEvent.Set();
                using var m = new Mutex(initiallyOwned: false, name: SingleInstanceMutexName);
                try
                {
                    if (m.WaitOne(TimeSpan.FromSeconds(3))) m.ReleaseMutex();
                }
                catch (AbandonedMutexException)
                {
                    m.ReleaseMutex();
                }
            }
        }
        catch (Exception ex)
        {
            Log.Warn("failed to signal running instance to quit", ex);
        }
    }

    public App()
    {
        InitializeComponent();
        // Before anything else, so a failure while building the window still reaches the log.
        Log.Initialize();
        SentryReporter.Initialize();
    }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        var cmdArgs = Environment.GetCommandLineArgs();
        if (cmdArgs.Contains("--quit", StringComparer.OrdinalIgnoreCase))
        {
            SignalRunningInstanceToQuit();
            Environment.Exit(0);
        }
        // Runs before the proxy restore and tray icon, so a second copy cannot undo the first one's proxy.
#if DEBUG
        // Debug harnesses never take the guard, so they still run next to a live copy.
        var harness = cmdArgs.Contains("--selftest") || cmdArgs.Contains("--smoke-pages");
#else
        const bool harness = false;
#endif
        if (!harness && !AcquireSingleInstance())
        {
            Log.Info("another instance is already running; exiting");
            Environment.Exit(0);
        }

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
