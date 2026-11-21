// SPDX-License-Identifier: MIT

using Xsecure.App.Ipc;

namespace Xsecure.App;

/// <summary>Subscribes to state transitions and emits Windows tray balloon notifications.</summary>
public static class Notifications
{
    private static TrayIcon? _tray;
    private static string _lastState = "";
    private static bool _primed;

    public static void Initialize(TrayIcon tray)
    {
        _tray = tray;
        ServiceClient.Instance.StatusChanged += OnStatus;
    }

    private static void OnStatus(Status status)
    {
        if (!_primed)
        {
            _primed = true;
            _lastState = status.State;
            return;
        }

        if (status.State == _lastState) return;
        var prev = _lastState;
        _lastState = status.State;

        if (_tray is null || !UiSettings.Current.NotificationsEnabled) return;
        if (status.State == "running" && prev != "running")
        {
            var body = string.IsNullOrEmpty(status.Warning)
                ? (status.Mode == "system_proxy" && status.ProxyPort is { } p ? $"127.0.0.1:{p}" : "TUN")
                : status.Warning;
            _tray.ShowBalloon(Strings.T("notify_connected"), body, isError: false);
        }
        else if (status.State == "stopped" && prev is "running" or "reconnecting")
        {
            _tray.ShowBalloon(Strings.T("notify_disconnected"), "", isError: false);
        }
        else if (status.State == "failed")
        {
            _tray.ShowBalloon(Strings.T("notify_failed"), status.Detail, isError: true);
        }
    }
}
