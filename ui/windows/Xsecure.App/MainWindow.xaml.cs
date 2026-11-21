// SPDX-License-Identifier: MIT

using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using WinRT.Interop;
using Xsecure.App.Ipc;
using Xsecure.App.Pages;

namespace Xsecure.App;

public sealed partial class MainWindow : Window
{
    public static nint MainHwnd { get; private set; }

    private readonly TrayIcon _tray;
    private bool _exiting;

    public MainWindow()
    {
        InitializeComponent();
        MainHwnd = WindowNative.GetWindowHandle(this);
        Title = Strings.T("app_title");
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1040, 740));
        var icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "xsecure.ico");
        if (File.Exists(icoPath)) AppWindow.SetIcon(icoPath);

        _tray = new TrayIcon();
        _tray.OpenRequested += ShowFromTray;
        _tray.ConnectToggleRequested += () => _ = ToggleFromTrayAsync();
        _tray.StartServiceRequested += () => _ = StartServiceFromTrayAsync();
        _tray.RoutingSelected += id => _ = ActivateRoutingFromTrayAsync(id);
        _tray.ProfileSelected += id => _ = ConnectProfileFromTrayAsync(id);
        _tray.QuitRequested += QuitApp;
        Notifications.Initialize(_tray);

        AppWindow.Closing += (_, args) =>
        {
            if (!_exiting && UiSettings.Current.MinimizeToTray)
            {
                args.Cancel = true;
                AppWindow.Hide();
                return;
            }
            _exiting = true;
        };

        var client = ServiceClient.Instance;
        client.StatusChanged += OnStatus;
        client.TrafficChanged += OnTraffic;
        client.ConnectionChanged += OnConnection;
        Strings.LanguageChanged += ApplyLanguage;

        Closed += (_, _) =>
        {
            client.StatusChanged -= OnStatus;
            client.TrafficChanged -= OnTraffic;
            client.ConnectionChanged -= OnConnection;
            Strings.LanguageChanged -= ApplyLanguage;
            SystemProxy.Restore();
            _tray.Dispose();
        };

        ApplyLanguage();
        ContentFrame.Navigate(typeof(HomePage));
        FooterState.Text = Strings.T("service_not_running");
        if (client.LastStatus is { } last) OnStatus(last);
    }

    public void ShowFromTray()
    {
        AppWindow.Show();
        Activate();
        SetForegroundWindow(MainHwnd);
    }

    private void QuitApp()
    {
        _exiting = true;
        SystemProxy.Restore();
        _tray.Dispose();
        Close();
    }

#if DEBUG
    internal async Task<(bool Ok, string Report)> SmokeNavigateAllPagesAsync()
    {
        var steps = new (NavigationViewItem Item, Type PageType, string Name)[]
        {
            (NavHome, typeof(HomePage), nameof(HomePage)),
            (NavServers, typeof(ProfilesPage), nameof(ProfilesPage)),
            (NavSplit, typeof(SplitPage), nameof(SplitPage)),
            (NavSubscriptions, typeof(SubscriptionsPage), nameof(SubscriptionsPage)),
            (NavLogs, typeof(LogsPage), nameof(LogsPage)),
            (NavSettings, typeof(SettingsPage), nameof(SettingsPage)),
        };

        var passed = new List<string>(steps.Length);
        foreach (var (item, pageType, name) in steps)
        {
            Nav.SelectedItem = item;
            await Task.Delay(150);
            var actual = ContentFrame.Content?.GetType();
            if (actual != pageType)
            {
                return (false, $"expected {name}, got {actual?.Name ?? "null"}");
            }
            passed.Add(name);
        }

        return (true, "ok: " + string.Join(", ", passed));
    }

    internal void QuitForTest() => QuitApp();
#endif

    private async Task StartServiceFromTrayAsync()
    {
        var res = await ServiceControl.StartOrInstallElevatedAsync();
        if (!res.Ok && !res.CancelledByUser && !string.IsNullOrEmpty(res.ErrorMessage))
        {
            _tray.ShowBalloon(Strings.T("svc_start_failed_title"), res.ErrorMessage, isError: true);
        }
    }

    private async Task ToggleFromTrayAsync()
    {
        var client = ServiceClient.Instance;
        if (!client.IsConnected) return;
        try
        {
            var status = await client.StatusAsync();
            if (status.IsActive)
            {
                await client.CallAsync("disconnect");
                return;
            }

            var settings = await client.CallAsync<Settings>("settings.get");
            var profileId = settings.LastProfileId;
            if (string.IsNullOrEmpty(profileId))
            {
                var profiles = await client.CallAsync<List<ProfileSummary>>("profiles.list");
                profileId = profiles.Count > 1 ? "__auto__" : profiles.FirstOrDefault()?.Id;
            }
            if (string.IsNullOrEmpty(profileId))
            {
                ShowFromTray();
                return;
            }

            var mode = string.IsNullOrEmpty(settings.LastMode) ? "tun" : settings.LastMode;
            await client.CallAsync("connect", new { profile_id = profileId, mode });
        }
        catch (Exception ex)
        {
            Log.Error("tray connect/disconnect failed", ex);
        }
    }

    private async Task ActivateRoutingFromTrayAsync(string id)
    {
        try
        {
            await ServiceClient.Instance.CallAsync("routing.activate", new { id });
            await _tray.RefreshRoutingAsync();
        }
        catch (Exception ex)
        {
            Log.Error("tray routing switch failed", ex);
        }
    }

    private async Task ConnectProfileFromTrayAsync(string profileId)
    {
        var client = ServiceClient.Instance;
        if (!client.IsConnected) return;
        try
        {
            var settings = await client.CallAsync<Settings>("settings.get");
            var mode = string.IsNullOrEmpty(settings.LastMode) ? "tun" : settings.LastMode;
            await client.CallAsync("connect", new { profile_id = profileId, mode });
        }
        catch (Exception ex)
        {
            Log.Error("tray server switch failed", ex);
        }
    }

    private void ApplyLanguage()
    {
        RootGrid.FlowDirection = Strings.IsRtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        NavHome.Content = Strings.T("nav_home");
        NavServers.Content = Strings.T("nav_servers");
        NavSplit.Content = Strings.T("nav_split");
        NavSubscriptions.Content = Strings.T("nav_subscriptions");
        NavLogs.Content = Strings.T("nav_logs");
        NavSettings.Content = Strings.T("nav_settings");

        AutomationProperties.SetName(NavHome, Strings.T("nav_home"));
        AutomationProperties.SetName(NavServers, Strings.T("nav_servers"));
        AutomationProperties.SetName(NavSplit, Strings.T("nav_split"));
        AutomationProperties.SetName(NavSubscriptions, Strings.T("nav_subscriptions"));
        AutomationProperties.SetName(NavLogs, Strings.T("nav_logs"));
        AutomationProperties.SetName(NavSettings, Strings.T("nav_settings"));

        if (Nav.SelectedItem is NavigationViewItem { Tag: string tag })
            Nav.Header = TitleForTag(tag);
        else
            Nav.Header = Strings.T("nav_home");

        if (ServiceClient.Instance.LastStatus is { } last && ServiceClient.Instance.IsConnected)
            OnStatus(last);
        else if (!ServiceClient.Instance.IsConnected)
            FooterState.Text = Strings.T("service_not_running");
    }

    private static string TitleForTag(string tag) => tag switch
    {
        "profiles" => Strings.T("nav_servers"),
        "split" => Strings.T("nav_split"),
        "subscriptions" => Strings.T("nav_subscriptions"),
        "logs" => Strings.T("nav_logs"),
        "settings" => Strings.T("nav_settings"),
        _ => Strings.T("nav_home"),
    };

    private void OnNavSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (ContentFrame is null) return;
        if (args.SelectedItem is not NavigationViewItem { Tag: string tag }) return;

        var page = tag switch
        {
            "profiles" => typeof(ProfilesPage),
            "split" => typeof(SplitPage),
            "subscriptions" => typeof(SubscriptionsPage),
            "logs" => typeof(LogsPage),
            "settings" => typeof(SettingsPage),
            _ => typeof(HomePage),
        };

        sender.Header = TitleForTag(tag);
        if (ContentFrame.CurrentSourcePageType != page) ContentFrame.Navigate(page);
    }

    private void OnStatus(Status status)
    {
        FooterState.Text = status.Detail.Length == 0 ? status.Label : $"{status.Label} — {status.Detail}";
        if (!status.IsActive) FooterSpeed.Text = "—";
    }

    private void OnTraffic(Traffic traffic) =>
        FooterSpeed.Text = $"↑ {Format.Rate(traffic.UpBps)}  ↓ {Format.Rate(traffic.DownBps)}";

    private void OnConnection(bool connected)
    {
        if (connected)
        {
            FooterState.Text = Strings.T("connecting_pipe");
            return;
        }

        FooterState.Text = Strings.T("service_not_running");
        FooterSpeed.Text = "—";
    }

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hWnd);
}
