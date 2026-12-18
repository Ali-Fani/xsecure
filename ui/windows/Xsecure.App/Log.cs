// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Text;
using Microsoft.UI.Xaml;
using Xsecure.App.Ipc;

namespace Xsecure.App;

/// <summary>
/// Append-only UI log: <c>%LOCALAPPDATA%\xsecure\logs\ui-YYYYMMDD.log</c>.
/// <para>
/// Nothing here throws. A log that cannot be written must never turn into a second bug, so every
/// IO failure is swallowed. The file is opened per write with <see cref="FileShare.ReadWrite"/>, so
/// it can be tailed while the app runs and is never left locked by a crash.
/// </para>
/// </summary>
public static class Log
{
    private const int MaxBuffered = 500;
    private static readonly object Gate = new();
    private static readonly List<LogEntry> Entries = [];
    private static string? _dir;

    public static event Action<LogEntry>? EntryLogged;

    /// <summary>Folder holding today's UI log. Created on first use.</summary>
    public static string Directory
    {
        get
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "xsecure", "logs");
            System.IO.Directory.CreateDirectory(dir);
            return dir;
        }
    }

    public static string FilePath => Path.Combine(Directory, $"ui-{DateTime.Now:yyyyMMdd}.log");

    public static List<LogEntry> RecentEntries()
    {
        lock (Gate)
        {
            return [.. Entries];
        }
    }

    /// <summary>
    /// Starts the log, then installs the handlers that catch what would otherwise be a silent
    /// crash: WinUI's UnhandledException, AppDomain's last-chance handler and unobserved tasks.
    /// </summary>
    public static void Initialize()
    {
        try
        {
            _dir = Directory;
        }
        catch (Exception)
        {
            // No log file, but the app must still start.
        }

        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            var ex = e.ExceptionObject as Exception;
            Error($"AppDomain unhandled exception (terminating: {e.IsTerminating})", ex);
            if (ex is not null) SentryReporter.CaptureException(ex, "AppDomain.UnhandledException", fatal: e.IsTerminating);
        };

        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            Error("Unobserved task exception", e.Exception);
            SentryReporter.CaptureException(e.Exception, "TaskScheduler.UnobservedTaskException", fatal: false);
            e.SetObserved();
        };

        if (Application.Current is { } app)
        {
            // Log and let it crash: swallowing it here would only hide the bug.
            app.UnhandledException += (_, e) =>
            {
                Error("WinUI unhandled exception", e.Exception);
                SentryReporter.CaptureException(e.Exception, "Application.UnhandledException", fatal: true);
            };
        }

        Info($"--- xsecure app started, {Environment.OSVersion} ---");
        Info($"version {typeof(Log).Assembly.GetName().Version}, runtime {Environment.Version}, " +
             $"elevated {IsElevated()}, base {AppContext.BaseDirectory}");
        Info($"log file {FilePath}");
    }

    public static void Info(string message) => Write("INFO", message, null);

    public static void Warn(string message, Exception? error = null) => Write("WARN", message, error);

    public static void Error(string message, Exception? error = null) => Write("ERROR", message, error);

    private static void Write(string level, string message, Exception? error)
    {
        var msg = new StringBuilder(message);
        if (error is not null)
        {
            msg.Append(": ").Append(error.GetType().Name).Append(": ").Append(error.Message);
            if (!string.IsNullOrEmpty(error.StackTrace)) msg.AppendLine().Append(error.StackTrace);
        }

        var fullMessage = msg.ToString();
        var text = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [{level}] {fullMessage}";
        Debug.WriteLine(text);

        var entry = new LogEntry
        {
            Ts = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"),
            Level = level,
            Source = "ui",
            Message = fullMessage,
        };

        lock (Gate)
        {
            if (Entries.Count >= MaxBuffered) Entries.RemoveAt(0);
            Entries.Add(entry);
            try
            {
                using var stream = new FileStream(
                    FilePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                using var writer = new StreamWriter(stream, new UTF8Encoding(false));
                writer.WriteLine(text);
            }
            catch (Exception)
            {
                // Logging must not throw; the Debug output above is all that is left.
            }
        }

        EntryLogged?.Invoke(entry);
    }

    private static bool IsElevated()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var principal = new System.Security.Principal.WindowsPrincipal(identity);
        return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }
}
