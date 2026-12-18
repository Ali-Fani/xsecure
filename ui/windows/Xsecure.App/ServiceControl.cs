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
    private const string ServiceExeName = "xsecure-service.exe";
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryConfig = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ScStatusProcessInfo = 0;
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
        var candidates = ServiceExeCandidates();
        return candidates.Count > 0 ? candidates[0] : null;
    }

    /// <summary>
    /// True when <paramref name="pid"/> belongs to the live Windows SCM service named <c>xsecure</c>
    /// and its registered binary path resolves to one of <see cref="ServiceExeCandidates"/>.
    /// Requires only non-elevated SCM query rights so it works when the service runs as LocalSystem.
    /// </summary>
    internal static bool IsTrustedRunningServicePid(uint pid)
    {
        if (pid == 0) return false;
        try
        {
            var scm = OpenSCManagerW(null, null, ScManagerConnect);
            if (scm == 0) return false;
            try
            {
                var svc = OpenServiceW(scm, ServiceName, ServiceQueryStatus | ServiceQueryConfig);
                if (svc == 0) return false;
                try
                {
                    if (!QueryServiceStatusEx(
                            svc,
                            ScStatusProcessInfo,
                            out var ssp,
                            (uint)Marshal.SizeOf<SERVICE_STATUS_PROCESS>(),
                            out _))
                    {
                        return false;
                    }

                    if (ssp.dwCurrentState is not (ServiceRunning or ServiceStartPending) ||
                        ssp.dwProcessId != pid)
                    {
                        return false;
                    }

                    _ = QueryServiceConfigW(svc, 0, 0, out var bytesNeeded);
                    if (bytesNeeded == 0) return false;

                    var buf = Marshal.AllocHGlobal((int)bytesNeeded);
                    try
                    {
                        if (!QueryServiceConfigW(svc, buf, bytesNeeded, out _))
                            return false;

                        var cfg = Marshal.PtrToStructure<QUERY_SERVICE_CONFIG>(buf);
                        var rawPath = cfg.lpBinaryPathName == 0
                            ? null
                            : Marshal.PtrToStringUni(cfg.lpBinaryPathName);
                        var exePath = ExtractServiceExePath(rawPath);
                        return !string.IsNullOrEmpty(exePath) && IsTrustedServicePath(exePath);
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(buf);
                    }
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
        catch (Exception)
        {
            return false;
        }
    }

    internal static string? ExtractServiceExePath(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;
        var s = commandLine.Trim();
        if (s[0] == '"')
        {
            var endQuote = s.IndexOf('"', 1);
            return endQuote > 1 ? s.Substring(1, endQuote - 1) : null;
        }

        var exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        while (exeIdx >= 0)
        {
            var end = exeIdx + 4;
            if (end == s.Length || char.IsWhiteSpace(s[end]))
                return s.Substring(0, end);
            exeIdx = s.IndexOf(".exe", end, StringComparison.OrdinalIgnoreCase);
        }

        var ws = s.IndexOfAny([' ', '\t']);
        return ws > 0 ? s.Substring(0, ws) : s;
    }

    /// <summary>
    /// True when <paramref name="imagePath"/> is one of the service exe paths this app would launch
    /// (compared as full normalized paths). Throws on a malformed path; callers must fail closed.
    /// </summary>
    internal static bool IsTrustedServicePath(string imagePath)
    {
        var full = Path.GetFullPath(imagePath);
        foreach (var candidate in ServiceExeCandidates())
        {
            if (string.Equals(Path.GetFullPath(candidate), full, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>
    /// Existing service exe paths in priority order: beside the UI, then (DEBUG) the newest build under the
    /// repo's target folders, then Program Files. FindServiceExe returns the first entry.
    /// </summary>
    private static List<string> ServiceExeCandidates()
    {
        var list = new List<string>(4);
        var besideUi = Path.Combine(AppContext.BaseDirectory, ServiceExeName);
        if (File.Exists(besideUi)) list.Add(besideUi);

#if DEBUG
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var release = Path.Combine(dir.FullName, "target", "release", ServiceExeName);
            var debug = Path.Combine(dir.FullName, "target", "debug", ServiceExeName);
            var hasRelease = File.Exists(release);
            var hasDebug = File.Exists(debug);
            if (hasRelease && hasDebug)
            {
                // Newer build first, as FindServiceExe always preferred.
                if (File.GetLastWriteTimeUtc(release) >= File.GetLastWriteTimeUtc(debug))
                {
                    list.Add(release);
                    list.Add(debug);
                }
                else
                {
                    list.Add(debug);
                    list.Add(release);
                }
            }
            else if (hasRelease) list.Add(release);
            else if (hasDebug) list.Add(debug);
            if (hasRelease || hasDebug) break;
            dir = dir.Parent;
        }
#endif

        var progFiles = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "xsecure",
            ServiceExeName);
        if (File.Exists(progFiles)) list.Add(progFiles);

        return list;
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

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct QUERY_SERVICE_CONFIG
    {
        public uint dwServiceType;
        public uint dwStartType;
        public uint dwErrorControl;
        public nint lpBinaryPathName;
        public nint lpLoadOrderGroup;
        public uint dwTagId;
        public nint lpDependencies;
        public nint lpServiceStartName;
        public nint lpDisplayName;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint OpenServiceW(nint hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatus(nint hService, out SERVICE_STATUS lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(
        nint hService,
        uint infoLevel,
        out SERVICE_STATUS_PROCESS lpBuffer,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryServiceConfigW(
        nint hService,
        nint lpServiceConfig,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(nint hSCObject);
}
