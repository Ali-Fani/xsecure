// SPDX-License-Identifier: MIT

using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.UI;
using WinRT.Interop;
using Xsecure.App.Ipc;
using Xsecure.App.Pages;

namespace Xsecure.App;

public sealed partial class MainWindow : Window
{
    public static nint MainHwnd { get; private set; }
    public static event Action<bool>? WindowVisibilityToggled;

    private readonly TrayIcon _tray;
    private readonly EventWaitHandle? _quitEvent;
    private readonly RegisteredWaitHandle? _quitWaitHandle;
    private bool _exiting;

    public MainWindow()
    {
        InitializeComponent();
        MainHwnd = WindowNative.GetWindowHandle(this);
        Title = Strings.T("app_title");
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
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
                WindowVisibilityToggled?.Invoke(false);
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
            _quitWaitHandle?.Unregister(null);
            _quitEvent?.Dispose();
            SystemProxy.Restore();
            _tray.Dispose();
        };

        try
        {
            _quitEvent = new EventWaitHandle(initialState: false, EventResetMode.ManualReset, App.QuitEventName);
            _quitWaitHandle = ThreadPool.RegisterWaitForSingleObject(
                _quitEvent,
                (_, _) => DispatcherQueue.TryEnqueue(QuitApp),
                state: null,
                millisecondsTimeOutInterval: Timeout.Infinite,
                executeOnlyOnce: true);
        }
        catch (Exception ex)
        {
            Log.Warn("could not register UI quit event", ex);
        }

        RootGrid.RequestedTheme = ParseTheme(UiSettings.Current.Theme);
        Theme.Current = RootGrid.RequestedTheme;
        ThemeToggleIcon.Glyph = RootGrid.ActualTheme == ElementTheme.Dark ? "\uE706" : "\uE708";
        var v = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version;
        FooterVersionText.Text = v is null ? "v0.1.0" : $"v{v.Major}.{v.Minor}.{v.Build}";
        UpdateTitleBarTheme();
        RootGrid.ActualThemeChanged += (_, _) => OnActualThemeChanged();
        ApplyLanguage();
        ContentFrame.Navigate(typeof(HomePage), null, new SuppressNavigationTransitionInfo());
        FooterState.Text = Strings.T("service_not_running");
        TopStatusPillText.Text = Strings.T("service_not_running");
        if (client.LastStatus is { } last) OnStatus(last);
    }

    public void ShowFromTray()
    {
        AppWindow.Show();
        WindowVisibilityToggled?.Invoke(true);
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
        try
        {
            var res = await ServiceControl.StartOrInstallElevatedAsync();
            if (!res.Ok && !res.CancelledByUser && !string.IsNullOrEmpty(res.ErrorMessage))
            {
                _tray.ShowBalloon(Strings.T("svc_start_failed_title"), res.ErrorMessage, isError: true);
            }
        }
        catch (Exception ex)
        {
            Log.Error("tray service start failed", ex);
            ShowTrayError("tray_error_service");
        }
    }

    private async Task ToggleFromTrayAsync()
    {
        var client = ServiceClient.Instance;
        if (!client.IsConnected) return;
        try
        {
            var status = await client.StatusAsync();
            if (status.IsActive || status.State is "starting" or "reconnecting" || (status.State == "failed" && status.KillSwitchBlocking))
            {
                await client.CallAsync("disconnect");
                return;
            }

            var settings = await client.CallAsync<Settings>("settings.get");
            var profiles = await client.CallAsync<List<ProfileSummary>>("profiles.list");
            var profileId = settings.LastProfileId;
            var validLast = !string.IsNullOrEmpty(profileId)
                && ((profileId == "__auto__" && profiles.Count > 1) || profiles.Any(p => p.Id == profileId));
            if (!validLast)
            {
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
            ShowTrayError("tray_error_connect");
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
            ShowTrayError("tray_error_routing");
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
            ShowTrayError("tray_error_server");
        }
    }

    private async void OnBugReportClick(object sender, RoutedEventArgs e)
    {
        if (RootGrid.XamlRoot is not null)
        {
            await BugReportDialog.ShowAsync(RootGrid.XamlRoot);
        }
    }

    private void OnThemeToggleClick(object sender, RoutedEventArgs e)
    {
        var toLight = RootGrid.ActualTheme == ElementTheme.Dark;
        RootGrid.RequestedTheme = toLight ? ElementTheme.Light : ElementTheme.Dark;
        Theme.Current = RootGrid.RequestedTheme;
        ThemeToggleIcon.Glyph = toLight ? "\uE708" : "\uE706"; // Moon : Sun
        UiSettings.Current.Theme = toLight ? "light" : "dark";
        UiSettings.Save();
        UpdateTitleBarTheme();
        RefreshStatusVisuals();
    }

    private static ElementTheme ParseTheme(string value) => value switch
    {
        "light" => ElementTheme.Light,
        "dark" => ElementTheme.Dark,
        _ => ElementTheme.Default,
    };

    private void OnActualThemeChanged()
    {
        // Also covers "system" following an OS theme change.
        Theme.Current = RootGrid.ActualTheme;
        ThemeToggleIcon.Glyph = RootGrid.ActualTheme == ElementTheme.Dark ? "\uE706" : "\uE708";
        UpdateTitleBarTheme();
        RefreshStatusVisuals();
    }

    /// <summary>Re-resolves the status-colored brushes for the current theme.</summary>
    private void RefreshStatusVisuals()
    {
        var client = ServiceClient.Instance;
        if (client.IsConnected && client.LastStatus is { } last) OnStatus(last);
        else OnConnection(client.IsConnected);
    }

    private void ShowTrayError(string messageKey) =>
        _tray.ShowBalloon(Strings.T("tray_error_title"), Strings.T(messageKey), isError: true);

    private void UpdateTitleBarTheme()
    {
        var tb = AppWindow.TitleBar;
        var dark = RootGrid.ActualTheme == ElementTheme.Dark;
        tb.ButtonBackgroundColor = Colors.Transparent;
        tb.ButtonInactiveBackgroundColor = Colors.Transparent;
        tb.ButtonForegroundColor = dark ? Colors.White : Color.FromArgb(255, 24, 24, 27);
        tb.ButtonInactiveForegroundColor = dark ? Color.FromArgb(255, 160, 160, 165) : Color.FromArgb(255, 113, 113, 122);
        tb.ButtonHoverBackgroundColor = dark ? Color.FromArgb(24, 255, 255, 255) : Color.FromArgb(18, 0, 0, 0);
        tb.ButtonHoverForegroundColor = dark ? Colors.White : Colors.Black;
        tb.ButtonPressedBackgroundColor = dark ? Color.FromArgb(40, 255, 255, 255) : Color.FromArgb(30, 0, 0, 0);
    }

    private async void OnTopQuickConnectClick(object sender, RoutedEventArgs e)
    {
        var client = ServiceClient.Instance;
        if (!client.IsConnected) return;

        TopQuickConnectButton.IsEnabled = false;
        try
        {
            var status = await client.StatusAsync();
            if (status.IsActive || status.State is "starting" or "reconnecting" || (status.State == "failed" && status.KillSwitchBlocking))
            {
                await client.CallAsync("disconnect");
            }
            else
            {
                var settings = await client.CallAsync<Settings>("settings.get");
                var profiles = await client.CallAsync<List<ProfileSummary>>("profiles.list");
                var profileId = settings.LastProfileId;
                var validLast = !string.IsNullOrEmpty(profileId)
                    && ((profileId == "__auto__" && profiles.Count > 1) || profiles.Any(p => p.Id == profileId));
                if (!validLast)
                {
                    profileId = profiles.Count > 1 ? "__auto__" : profiles.FirstOrDefault()?.Id;
                }
                if (string.IsNullOrEmpty(profileId))
                {
                    Nav.SelectedItem = NavServers;
                    return;
                }

                var mode = string.IsNullOrEmpty(settings.LastMode) ? "tun" : settings.LastMode;
                await client.CallAsync("connect", new { profile_id = profileId, mode });
            }

            if (client.LastStatus is { } st) OnStatus(st);
        }
        catch (Exception ex)
        {
            Log.Error("top quick connect/disconnect failed", ex);
            ShowTrayError("tray_error_connect");
        }
        finally
        {
            TopQuickConnectButton.IsEnabled = client.IsConnected;
        }
    }

    private void ApplyLanguage()
    {
        RootGrid.FlowDirection = Strings.IsRtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        // Margins and padding are physical (not mirrored by FlowDirection), so set them per direction.
        SidebarTitleStack.Margin = Strings.IsRtl ? new Thickness(0, 0, 10, 0) : new Thickness(10, 0, 0, 0);
        AppTitleBar.Padding = Strings.IsRtl ? new Thickness(140, 0, 14, 0) : new Thickness(14, 0, 140, 0);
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

        SidebarSubtitle.Text = Strings.T("nav_brand_subtitle");
        ToolTipService.SetToolTip(BugReportButton, Strings.T("bug_btn_tooltip"));
        AutomationProperties.SetName(BugReportButton, Strings.T("bug_btn_tooltip"));
        ToolTipService.SetToolTip(ThemeToggleButton, Strings.T("theme_toggle"));
        AutomationProperties.SetName(ThemeToggleButton, Strings.T("theme_toggle"));

        var title = Nav.SelectedItem is NavigationViewItem { Tag: string tag } ? TitleForTag(tag) : Strings.T("nav_home");
        Nav.Header = title;
        PageTitleText.Text = title;

        if (ServiceClient.Instance.LastStatus is { } last && ServiceClient.Instance.IsConnected)
        {
            OnStatus(last);
        }
        else if (!ServiceClient.Instance.IsConnected)
        {
            FooterState.Text = Strings.T("service_not_running");
            TopStatusPillText.Text = Strings.T("service_not_running");
        }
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

        var title = TitleForTag(tag);
        sender.Header = title;
        PageTitleText.Text = title;
        if (ContentFrame.CurrentSourcePageType != page)
        {
            ContentFrame.Navigate(page, null, new SuppressNavigationTransitionInfo());
        }
    }

    private void OnStatus(Status status)
    {
        FooterState.Text = status.Label;
        ToolTipService.SetToolTip(
            FooterState,
            status.Detail.Length == 0 ? status.Label : $"{status.Label} — {status.Detail}");
        if (!status.IsActive) FooterSpeed.Text = "—";

        var isStartingOrReconnecting = status.State is "starting" or "reconnecting";
        var isConnected = status.State == "running";
        var isFailed = status.State == "failed";

        var dotBrush = isConnected
            ? "SystemFillColorSuccessBrush"
            : (isStartingOrReconnecting ? "SystemFillColorCautionBrush" : (isFailed ? "SystemFillColorCriticalBrush" : "TextFillColorTertiaryBrush"));

        FooterStatusDot.Fill = Theme.Brush(dotBrush);
        TopStatusDot.Fill = Theme.Brush(dotBrush);

        if (isConnected)
        {
            TopStatusPillText.Text = Strings.T("state_running");
            TopQuickConnectText.Text = Strings.T("btn_disconnect");
            TopQuickConnectIcon.Glyph = "\uE71A"; // Stop
        }
        else if (isStartingOrReconnecting)
        {
            TopStatusPillText.Text = Strings.T("state_starting");
            TopQuickConnectText.Text = Strings.T("btn_cancel");
            TopQuickConnectIcon.Glyph = "\uE711"; // Cancel
        }
        else if (isFailed)
        {
            TopStatusPillText.Text = Strings.T("state_failed");
            if (status.KillSwitchBlocking)
            {
                TopQuickConnectText.Text = Strings.T("btn_unblock");
                TopQuickConnectIcon.Glyph = "\uE71A"; // Stop
            }
            else
            {
                TopQuickConnectText.Text = Strings.T("btn_connect");
                TopQuickConnectIcon.Glyph = "\uE768"; // Play
            }
        }
        else
        {
            TopStatusPillText.Text = Strings.T("status_stopped");
            TopQuickConnectText.Text = Strings.T("btn_connect");
            TopQuickConnectIcon.Glyph = "\uE768"; // Play
        }
        TopQuickConnectButton.IsEnabled = ServiceClient.Instance.IsConnected;
    }

    private void OnTraffic(Traffic traffic) =>
        // LRM marks keep the arrows and rates in left-to-right order under RTL.
        FooterSpeed.Text = $"‎↑ {Format.Rate(traffic.UpBps)}  ↓ {Format.Rate(traffic.DownBps)}‎";

    private void OnConnection(bool connected)
    {
        if (connected)
        {
            FooterState.Text = Strings.T("connecting_pipe");
            TopStatusPillText.Text = Strings.T("connecting_pipe");
            FooterStatusDot.Fill = Theme.Brush("SystemFillColorCautionBrush");
            TopStatusDot.Fill = Theme.Brush("SystemFillColorCautionBrush");
            TopQuickConnectButton.IsEnabled = true;
            return;
        }

        FooterState.Text = Strings.T("service_not_running");
        TopStatusPillText.Text = Strings.T("service_not_running");
        FooterStatusDot.Fill = Theme.Brush("TextFillColorTertiaryBrush");
        TopStatusDot.Fill = Theme.Brush("TextFillColorTertiaryBrush");
        FooterSpeed.Text = "—";
        TopQuickConnectButton.IsEnabled = false;
    }

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hWnd);
}
