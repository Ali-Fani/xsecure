// SPDX-License-Identifier: MIT

using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;
using Xsecure.App.Ipc;

namespace Xsecure.App;

/// <summary>
/// Manages HKCU Internet Settings proxy in the user session (the service runs as LocalSystem
/// and cannot modify the interactive user's registry hive). Backs up prior user settings so a
/// crash recovery or disconnect always restores the original configuration.
/// </summary>
public static class SystemProxy
{
    private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;

    private static readonly string BackupPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "xsecure",
        "proxy-backup.json");

    private sealed class Backup
    {
        public int ProxyEnable { get; set; }
        public string? ProxyServer { get; set; }
        public string? ProxyOverride { get; set; }

        // Written only by builds that also turn off PAC/auto-detect. Older backups lack it and are left alone on restore.
        public bool PacSaved { get; set; }
        public string? AutoConfigUrl { get; set; }
        public int? AutoDetect { get; set; }
    }

    private static bool _hooked;
    private static ushort _appliedPort;

    public static void Initialize()
    {
        if (_hooked) return;
        _hooked = true;

        // Restore on any normal process exit (Environment.Exit, last window closed) so a stale
        // proxy pointing at our dead local port is never left behind. Restore() is idempotent and non-throwing.
        AppDomain.CurrentDomain.ProcessExit += (_, _) => Restore();

        var client = ServiceClient.Instance;
        client.StatusChanged += OnStatus;
        client.ConnectionChanged += OnConnection;

        // Recover stale proxy settings left behind if the UI crashed while system_proxy was active.
        if (File.Exists(BackupPath) && client.LastStatus?.IsActive != true)
        {
            Restore();
        }
    }

    public static void Reapply()
    {
        if (!UiSettings.Current.AutoSetSystemProxy)
        {
            Restore();
            return;
        }

        if (ServiceClient.Instance.LastStatus is { } status
            && status.State == "running"
            && status.Mode == "system_proxy"
            && status.ProxyPort is > 0)
        {
            Apply(status.ProxyPort.Value, force: true);
        }
    }

    public static string StatusSummary()
    {
        if (!UiSettings.Current.AutoSetSystemProxy)
        {
            if (ServiceClient.Instance.LastStatus is { State: "running", Mode: "system_proxy", ProxyPort: > 0 } st)
                return string.Format(Strings.T("shell_proxy_manual_active"), st.ProxyPort);
            return Strings.T("shell_proxy_manual_disabled");
        }
        if (_appliedPort > 0) return string.Format(Strings.T("shell_proxy_active"), _appliedPort);
        return Strings.T("shell_proxy_inactive");
    }

    private static void OnConnection(bool connected)
    {
        if (!connected && _appliedPort != 0)
        {
            Restore();
        }
    }

    private static void OnStatus(Status status)
    {
        if (status.State == "running" && status.Mode == "system_proxy" && status.ProxyPort is > 0)
        {
            if (UiSettings.Current.AutoSetSystemProxy) Apply(status.ProxyPort.Value);
            else Restore();
        }
        else if (status.State is "stopped" or "failed" || (status.State == "running" && status.Mode != "system_proxy"))
        {
            if (_appliedPort != 0 || File.Exists(BackupPath))
            {
                Restore();
            }
        }
    }

    private static void Apply(ushort port, bool force = false)
    {
        if (!force && _appliedPort == port) return;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
            if (key is null) return;

            // Save the user's original values once. A backup from an older build has no PAC fields yet, so add them now.
            Backup? saved = null;
            if (File.Exists(BackupPath))
            {
                try
                {
                    saved = JsonSerializer.Deserialize<Backup>(File.ReadAllText(BackupPath));
                }
                catch (JsonException ex)
                {
                    Log.Warn("corrupt proxy-backup.json found during Apply; replacing", ex);
                    try { File.Delete(BackupPath); } catch (Exception) { }
                }
            }
            if (saved is null || !saved.PacSaved)
            {
                var backup = saved ?? new Backup
                {
                    ProxyEnable = key.GetValue("ProxyEnable") is int e ? e : 0,
                    ProxyServer = key.GetValue("ProxyServer") as string,
                    ProxyOverride = key.GetValue("ProxyOverride") as string,
                };
                backup.PacSaved = true;
                backup.AutoConfigUrl = key.GetValue("AutoConfigURL") as string;
                backup.AutoDetect = key.GetValue("AutoDetect") as int?;
                var dir = Path.GetDirectoryName(BackupPath);
                if (dir is not null) Directory.CreateDirectory(dir);
                var tmp = BackupPath + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(backup));
                File.Move(tmp, BackupPath, overwrite: true);
            }

            var bypass = string.IsNullOrWhiteSpace(UiSettings.Current.SystemProxyBypass)
                ? UiSettings.DefaultProxyBypass
                : UiSettings.Current.SystemProxyBypass.Trim();

            key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
            key.SetValue("ProxyServer", $"127.0.0.1:{port}", RegistryValueKind.String);
            key.SetValue("ProxyOverride", bypass, RegistryValueKind.String);
            // A PAC script or auto-detect would override the manual proxy, so turn them off while applied.
            key.SetValue("AutoDetect", 0, RegistryValueKind.DWord);
            key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
            NotifyWinInet();
            _appliedPort = port;
            Log.Info($"Windows system proxy enabled at 127.0.0.1:{port}");
        }
        catch (Exception ex)
        {
            Log.Error("failed to set Windows system proxy", ex);
        }
    }

    public static void Restore()
    {
        try
        {
            if (!File.Exists(BackupPath))
            {
                _appliedPort = 0;
                return;
            }

            Backup? backup = null;
            try
            {
                backup = JsonSerializer.Deserialize<Backup>(File.ReadAllText(BackupPath));
            }
            catch (JsonException ex)
            {
                Log.Warn("corrupt proxy-backup.json found during Restore; deleting and clearing local proxy", ex);
                using var k = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
                if (k is not null && k.GetValue("ProxyServer") is string srv && srv.StartsWith("127.0.0.1:", StringComparison.Ordinal))
                {
                    k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                    NotifyWinInet();
                }
                File.Delete(BackupPath);
                _appliedPort = 0;
                return;
            }
            backup ??= new Backup();
            using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
            if (key is not null)
            {
                key.SetValue("ProxyEnable", backup.ProxyEnable, RegistryValueKind.DWord);
                if (backup.ProxyServer is not null)
                    key.SetValue("ProxyServer", backup.ProxyServer, RegistryValueKind.String);
                else
                    key.DeleteValue("ProxyServer", throwOnMissingValue: false);

                if (backup.ProxyOverride is not null)
                    key.SetValue("ProxyOverride", backup.ProxyOverride, RegistryValueKind.String);
                else
                    key.DeleteValue("ProxyOverride", throwOnMissingValue: false);

                if (backup.PacSaved)
                {
                    if (backup.AutoConfigUrl is not null)
                        key.SetValue("AutoConfigURL", backup.AutoConfigUrl, RegistryValueKind.String);
                    else
                        key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);

                    if (backup.AutoDetect is { } autoDetect)
                        key.SetValue("AutoDetect", autoDetect, RegistryValueKind.DWord);
                    else
                        key.DeleteValue("AutoDetect", throwOnMissingValue: false);
                }

                NotifyWinInet();
            }

            File.Delete(BackupPath);
            _appliedPort = 0;
            Log.Info("Windows system proxy restored");
        }
        catch (Exception ex)
        {
            Log.Error("failed to restore Windows system proxy", ex);
        }
    }

    private static void NotifyWinInet()
    {
        InternetSetOptionW(0, InternetOptionSettingsChanged, 0, 0);
        InternetSetOptionW(0, InternetOptionRefresh, 0, 0);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOptionW(nint hInternet, int dwOption, nint lpBuffer, int dwBufferLength);
}
