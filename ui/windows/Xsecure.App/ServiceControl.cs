// SPDX-License-Identifier: MIT

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Xsecure.App;

public enum WinServiceState
{
    NotInstalled,
    Stopped,
    StartPending,
    StopPending,
    Running,
    Unknown,
}

public readonly record struct ServiceActionResult(bool Ok, bool CancelledByUser, string? ErrorMessage);

/// <summary>
/// Non-elevated SCM status queries and one-click UAC-elevated lifecycle actions for xsecure-service.
/// </summary>
public static class ServiceControl
{
    private const string ServiceName = "xsecure";
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ErrorServiceDoesNotExist = 1060;
    private const int ErrorCancelled = 1223;

    private const uint ServiceStopped = 0x00000001;
    private const uint ServiceStartPending = 0x00000002;
    private const uint ServiceStopPending = 0x00000003;
    private const uint ServiceRunning = 0x00000004;

    public static WinServiceState QueryState()
    {
        var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == 0) return WinServiceState.Unknown;
        try
        {
            var svc = OpenServiceW(scm, ServiceName, ServiceQueryStatus);
            if (svc == 0)
            {
                return Marshal.GetLastWin32Error() == ErrorServiceDoesNotExist
                    ? WinServiceState.NotInstalled
                    : WinServiceState.Unknown;
            }
            try
            {
                if (!QueryServiceStatus(svc, out var status))
                    return WinServiceState.Unknown;

                return status.dwCurrentState switch
                {
                    ServiceStopped => WinServiceState.Stopped,
                    ServiceStartPending => WinServiceState.StartPending,
                    ServiceStopPending => WinServiceState.StopPending,
                    ServiceRunning => WinServiceState.Running,
                    _ => WinServiceState.Unknown,
                };
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    public static string DescribeState(WinServiceState state) => state switch
    {
        WinServiceState.NotInstalled => Strings.T("svc_state_not_installed"),
        WinServiceState.Stopped => Strings.T("svc_state_stopped"),
        WinServiceState.StartPending => Strings.T("svc_state_start_pending"),
        WinServiceState.StopPending => Strings.T("svc_state_stop_pending"),
        WinServiceState.Running => Strings.T("svc_state_running"),
        _ => Strings.T("svc_state_unknown"),
    };

    public static string? FindServiceExe()
    {
        var baseDir = AppContext.BaseDirectory;
        var besideUi = Path.Combine(baseDir, "xsecure-service.exe");
        if (File.Exists(besideUi)) return besideUi;

#if DEBUG
        var dir = new DirectoryInfo(baseDir);
        while (dir is not null)
        {
            var release = Path.Combine(dir.FullName, "target", "release", "xsecure-service.exe");
            var debug = Path.Combine(dir.FullName, "target", "debug", "xsecure-service.exe");
            var hasRelease = File.Exists(release);
            var hasDebug = File.Exists(debug);
            if (hasRelease && hasDebug)
            {
                return File.GetLastWriteTimeUtc(release) >= File.GetLastWriteTimeUtc(debug)
                    ? release
                    : debug;
            }
            if (hasRelease) return release;
            if (hasDebug) return debug;
            dir = dir.Parent;
        }
#endif

        var progFiles = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "xsecure",
            "xsecure-service.exe");
        if (File.Exists(progFiles)) return progFiles;

        return null;
    }

    public static Task<ServiceActionResult> StartOrInstallElevatedAsync()
    {
        var state = QueryState();
        if (state is WinServiceState.Running or WinServiceState.StartPending)
            return Task.FromResult(new ServiceActionResult(true, false, null));

        var exe = FindServiceExe();
        if (state == WinServiceState.NotInstalled)
        {
            if (exe is null)
                return Task.FromResult(new ServiceActionResult(false, false, Strings.T("svc_exe_not_found")));

            return RunElevatedAsync(exe, "--install --start --auto");
        }

        return exe is not null
            ? RunElevatedAsync(exe, "--start")
            : RunElevatedAsync("sc.exe", $"start {ServiceName}");
    }

    public static Task<ServiceActionResult> StopElevatedAsync()
    {
        var state = QueryState();
        if (state is WinServiceState.Stopped or WinServiceState.NotInstalled)
            return Task.FromResult(new ServiceActionResult(true, false, null));

        var exe = FindServiceExe();
        return exe is not null
            ? RunElevatedAsync(exe, "--stop")
            : RunElevatedAsync("sc.exe", $"stop {ServiceName}");
    }

    public static Task<ServiceActionResult> UninstallElevatedAsync()
    {
        var state = QueryState();
        if (state == WinServiceState.NotInstalled)
            return Task.FromResult(new ServiceActionResult(true, false, null));

        var exe = FindServiceExe();
        return exe is not null
            ? RunElevatedAsync(exe, "--uninstall")
            : RunElevatedAsync("sc.exe", $"delete {ServiceName}");
    }

    private static async Task<ServiceActionResult> RunElevatedAsync(string fileName, string arguments)
    {
        try
        {
            var exitCode = await Task.Run(() =>
            {
                var psi = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden,
                };
                using var proc = Process.Start(psi);
                if (proc is null) return -1;
                proc.WaitForExit();
                return proc.ExitCode;
            });

            if (exitCode == 0)
            {
                Log.Info($"elevated service command succeeded: \"{fileName}\" {arguments}");
                return new ServiceActionResult(true, false, null);
            }

            var logMsg = $"\"{fileName}\" {arguments} exited with code {exitCode}.";
            Log.Warn(logMsg);
            var msg = $"{Path.GetFileName(fileName)} {arguments} exited with code {exitCode}.";
            return new ServiceActionResult(false, false, msg);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            Log.Info("elevated service command cancelled by user (UAC declined)");
            return new ServiceActionResult(false, true, Strings.T("svc_uac_cancelled"));
        }
        catch (Exception ex)
        {
            Log.Error("elevated service command failed", ex);
            return new ServiceActionResult(false, false, ex.Message);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint OpenServiceW(nint hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatus(nint hService, out SERVICE_STATUS lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(nint hSCObject);
}
