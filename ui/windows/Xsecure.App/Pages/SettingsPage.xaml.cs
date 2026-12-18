// SPDX-License-Identifier: MIT

using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Xsecure.App.Ipc;

namespace Xsecure.App.Pages;

public sealed partial class SettingsPage : Page
{
    private readonly ServiceClient _client = ServiceClient.Instance;
    private Settings _current = new();
    private bool _ready;
    // Greater than zero while a LoadAsync runs or while code sets controls programmatically.
    // Handlers ignore their events then, so a finishing load cannot re-open the gate for another one.
    private int _suppressDepth;
    private bool _svcBusy;
    private bool _hooked;

    private bool EventsSuppressed => Volatile.Read(ref _suppressDepth) > 0;

    public SettingsPage()
    {
        InitializeComponent();
        _ready = true;
        Loaded += async (_, _) =>
        {
            LogPathText.Text = Log.FilePath;
            if (!_hooked)
            {
                _hooked = true;
                _client.ConnectionChanged += OnConnection;
                _client.StatusChanged += OnStatusChanged;
                Strings.LanguageChanged += ApplyLanguage;
            }
            ApplyLanguage();
            await LoadAsync();
        };
        Unloaded += (_, _) =>
        {
            if (!_hooked) return;
            _hooked = false;
            _client.ConnectionChanged -= OnConnection;
            _client.StatusChanged -= OnStatusChanged;
            Strings.LanguageChanged -= ApplyLanguage;
        };
    }

    private void ApplyLanguage()
    {
        TrayHeader.Text = Strings.T("settings_tray_header");
        MinimizeToTraySwitch.Header = Strings.T("settings_minimize_tray");
        MinimizeToTrayDesc.Text = Strings.T("settings_minimize_tray_desc");
        StartWithWindowsSwitch.Header = Strings.T("settings_autostart");
        StartWithWindowsDesc.Text = Strings.T("settings_autostart_desc");
        NotificationsSwitch.Header = Strings.T("settings_notifications");
        NotificationsDesc.Text = Strings.T("settings_notifications_desc");

        ProxyHeader.Text = Strings.T("settings_proxy_header");
        AutoSystemProxySwitch.Header = Strings.T("settings_auto_proxy");
        AutoSystemProxyDesc.Text = Strings.T("settings_auto_proxy_desc");
        ProxyPortBox.Header = Strings.T("settings_proxy_port");
        ProxyPortBox.PlaceholderText = Strings.T("settings_proxy_port_placeholder");
        ProxyPortDesc.Text = Strings.T("settings_proxy_port_desc");
        ProxyBypassBox.Header = Strings.T("settings_proxy_bypass");
        SaveProxyButton.Content = Strings.T("btn_save_proxy");

        KillSwitch.Header = Strings.T("settings_ks");
        KillSwitchDesc.Text = Strings.T("settings_ks_desc");
        AllowLanSwitch.Header = Strings.T("settings_allow_lan");
        AllowLanDesc.Text = Strings.T("settings_allow_lan_desc");
        AutoConnectSwitch.Header = Strings.T("settings_autoconnect");
        AutoConnectDesc.Text = Strings.T("settings_autoconnect_desc");
        DnsHeader.Text = Strings.T("settings_dns");
        RemoteDnsBox.Header = Strings.T("settings_remote_dns");
        LocalDnsBox.Header = Strings.T("settings_local_dns");
        LocalDnsBox.PlaceholderText = Strings.T("settings_local_dns_placeholder");
        GeoIpUrlBox.Header = Strings.T("settings_geoip_url");
        GeositeUrlBox.Header = Strings.T("settings_geosite_url");
        SaveDnsButton.Content = Strings.T("btn_save_dns");
        TunHeader.Text = Strings.T("settings_tun_stack");
        TunStackBox.Header = Strings.T("settings_tun_stack");
        TunStackMixedItem.Content = Strings.T("tun_stack_mixed");
        TunStackSystemItem.Content = Strings.T("tun_stack_system");
        TunStackGvisorItem.Content = Strings.T("tun_stack_gvisor");
        TunStackDesc.Text = Strings.T("settings_tun_stack_desc");
        TunIpv6Switch.Header = Strings.T("settings_tun_ipv6");
        TunIpv6Desc.Text = Strings.T("settings_tun_ipv6_desc");
        LanguageBox.Header = Strings.T("settings_language");
        ServiceHeader.Text = Strings.T("settings_service_header");
        PipeNoteText.Text = Strings.T("settings_pipe_note");
        LogsHeader.Text = Strings.T("settings_logs_header");
        LogsNoteText.Text = Strings.T("settings_logs_note");
        SentrySwitch.Header = Strings.T("settings_sentry_header");
        SentryDesc.Text = SentryReporter.IsConfigured
            ? Strings.T("settings_sentry_desc")
            : Strings.T("settings_sentry_desc_unconfigured");
        OpenLogsButton.Content = Strings.T("btn_open_logs");
        ReportBugButton.Content = Strings.T("bug_btn_open");
        ProxyStatusText.Text = SystemProxy.StatusSummary();
        _ = RefreshServiceControlsAsync();
    }

    private void OnConnection(bool connected) => _ = LoadAsync();

    private void OnStatusChanged(Status _) => ProxyStatusText.Text = SystemProxy.StatusSummary();

    private async Task LoadAsync()
    {
        Interlocked.Increment(ref _suppressDepth);
        try
        {
            var ui = UiSettings.Current;
            MinimizeToTraySwitch.IsOn = ui.MinimizeToTray;
            StartWithWindowsSwitch.IsOn = Startup.IsEnabled();
            NotificationsSwitch.IsOn = ui.NotificationsEnabled;
            AutoSystemProxySwitch.IsOn = ui.AutoSetSystemProxy;
            SentrySwitch.IsOn = ui.SentryEnabled;
            SentrySwitch.IsEnabled = SentryReporter.IsConfigured;
            ProxyBypassBox.Text = ui.SystemProxyBypass;
            ProxyStatusText.Text = SystemProxy.StatusSummary();
            LanguageBox.SelectedIndex = Strings.Language == "fa" ? 1 : 0;

            if (!_client.IsConnected)
            {
                ServiceText.Text = Strings.T("service_not_running");
                SetServiceControlsEnabled(false);
                return;
            }

            _current = await _client.CallAsync<Settings>("settings.get");
            KillSwitch.IsOn = _current.KillSwitch;
            AllowLanSwitch.IsOn = _current.AllowLan;
            AutoConnectSwitch.IsOn = _current.AutoConnect;
            ProxyPortBox.Text = _current.ProxyPort?.ToString() ?? "";
            RemoteDnsBox.Text = _current.RemoteDns;
            LocalDnsBox.Text = _current.LocalDns ?? "";
            GeoIpUrlBox.Text = _current.GeoipUrl ?? "";
            GeositeUrlBox.Text = _current.GeositeUrl ?? "";
            TunStackBox.SelectedIndex = (_current.TunStack?.ToLowerInvariant()) switch
            {
                "system" => 1,
                "gvisor" => 2,
                _ => 0, // default "mixed"
            };
            TunIpv6Switch.IsOn = _current.TunIpv6;
            SetServiceControlsEnabled(true);
            ServiceText.Text = Strings.T("settings_connected_note");
        }
        catch (Exception ex)
        {
            Log.Error("loading settings failed", ex);
            ServiceText.Text = Strings.T("settings_service_error") + ex.Message;
            SetServiceControlsEnabled(false);
        }
        finally
        {
            Interlocked.Decrement(ref _suppressDepth);
            await RefreshServiceControlsAsync();
        }
    }

    private async Task RefreshServiceControlsAsync()
    {
        var (state, exe) = await Task.Run(() => (ServiceControl.QueryState(), ServiceControl.FindServiceExe()));
        var exeNote = exe ?? Strings.T("svc_exe_missing_note");
        ServiceStateText.Text = $"{Strings.T("svc_state_label")}: {ServiceControl.DescribeState(state)} ({exeNote})";
        var rawUiVer = System.Reflection.Assembly.GetExecutingAssembly()
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>()
            .FirstOrDefault()?.InformationalVersion ?? "0.1.0";
        var plusIdx = rawUiVer.IndexOf('+');
        var uiVer = plusIdx >= 0 ? rawUiVer[..plusIdx] : rawUiVer;
        var svcVer = _client.ServiceVersion ?? Strings.T("settings_version_offline");
        VersionText.Text = $"{Strings.T("settings_version_ui")}: v{uiVer} · {Strings.T("settings_version_service")}: {( _client.ServiceVersion is not null ? $"v{svcVer}" : svcVer )}";

        SvcStartButton.Content = state == WinServiceState.NotInstalled
            ? Strings.T("btn_svc_install_start")
            : Strings.T("btn_svc_start");
        SvcStopButton.Content = Strings.T("btn_svc_stop");
        SvcUninstallButton.Content = Strings.T("btn_svc_uninstall");

        if (_svcBusy)
        {
            SvcStartButton.IsEnabled = false;
            SvcStopButton.IsEnabled = false;
            SvcUninstallButton.IsEnabled = false;
            return;
        }

        SvcStartButton.IsEnabled = state is not (WinServiceState.Running or WinServiceState.StartPending);
        SvcStopButton.IsEnabled = state is WinServiceState.Running or WinServiceState.StartPending;
        SvcUninstallButton.IsEnabled = state != WinServiceState.NotInstalled;
    }

    private async void OnSvcStartClick(object sender, RoutedEventArgs e)
    {
        if (!_ready || _svcBusy) return;
        await RunServiceActionAsync(ServiceControl.StartOrInstallElevatedAsync, Strings.T("svc_action_started"));
    }

    private async void OnSvcStopClick(object sender, RoutedEventArgs e)
    {
        if (!_ready || _svcBusy) return;
        await RunServiceActionAsync(ServiceControl.StopElevatedAsync, Strings.T("svc_action_stopped"));
    }

    private async void OnSvcUninstallClick(object sender, RoutedEventArgs e)
    {
        if (!_ready || _svcBusy) return;
        var dialog = new ContentDialog
        {
            Title = Strings.T("svc_uninstall_title"),
            Content = Strings.T("svc_uninstall_confirm"),
            PrimaryButtonText = Strings.T("btn_svc_uninstall"),
            CloseButtonText = Strings.T("btn_cancel"),
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = XamlRoot,
        };
        if (await DialogGuard.ShowAsync(dialog) != ContentDialogResult.Primary) return;

        await RunServiceActionAsync(ServiceControl.UninstallElevatedAsync, Strings.T("svc_action_uninstalled"));
    }

    private async Task RunServiceActionAsync(Func<Task<ServiceActionResult>> action, string successMessage)
    {
        _svcBusy = true;
        await RefreshServiceControlsAsync();
        try
        {
            var res = await action();
            if (res.Ok)
                Status(true, successMessage);
            else
                Status(false, res.ErrorMessage ?? Strings.T("svc_start_failed_title"));
        }
        finally
        {
            _svcBusy = false;
            await RefreshServiceControlsAsync();
        }
    }

    private void SetServiceControlsEnabled(bool enabled)
    {
        ProxyPortBox.IsEnabled = enabled;
        KillSwitch.IsEnabled = enabled;
        AllowLanSwitch.IsEnabled = enabled;
        AutoConnectSwitch.IsEnabled = enabled;
        RemoteDnsBox.IsEnabled = enabled;
        LocalDnsBox.IsEnabled = enabled;
        GeoIpUrlBox.IsEnabled = enabled;
        GeositeUrlBox.IsEnabled = enabled;
        SaveDnsButton.IsEnabled = enabled;
        TunStackBox.IsEnabled = enabled;
        TunIpv6Switch.IsEnabled = enabled;
    }

    private void OnUiSettingToggled(object sender, RoutedEventArgs e)
    {
        if (!_ready || EventsSuppressed) return;
        var ui = UiSettings.Current;
        ui.MinimizeToTray = MinimizeToTraySwitch.IsOn;
        ui.NotificationsEnabled = NotificationsSwitch.IsOn;
        ui.AutoSetSystemProxy = AutoSystemProxySwitch.IsOn;
        UiSettings.Save();
        SystemProxy.Reapply();
        ProxyStatusText.Text = SystemProxy.StatusSummary();
        Status(true, Strings.T("settings_ui_saved"));
    }

    private async void OnSaveProxy(object sender, RoutedEventArgs e)
    {
        if (!_ready || EventsSuppressed) return;
        var ui = UiSettings.Current;
        ui.AutoSetSystemProxy = AutoSystemProxySwitch.IsOn;
        ui.SystemProxyBypass = string.IsNullOrWhiteSpace(ProxyBypassBox.Text)
            ? UiSettings.DefaultProxyBypass
            : ProxyBypassBox.Text.Trim();
        ProxyBypassBox.Text = ui.SystemProxyBypass;
        UiSettings.Save();
        SystemProxy.Reapply();
        ProxyStatusText.Text = SystemProxy.StatusSummary();

        if (!_client.IsConnected)
        {
            Status(true, Strings.T("settings_proxy_saved_offline"));
            return;
        }

        var rawPort = ProxyPortBox.Text.Trim();
        ushort? port = null;
        if (rawPort.Length > 0)
        {
            if (!ushort.TryParse(rawPort, out var parsed) || parsed < 1024)
            {
                Status(false, Strings.T("settings_proxy_port_invalid"));
                return;
            }
            port = parsed;
        }

        await SaveServiceSettingsAsync(port, overrideProxyPort: true, actionLabel: Strings.T("settings_proxy_saved"));
    }

    private async void OnSettingToggled(object sender, RoutedEventArgs e)
    {
        if (!_ready || EventsSuppressed || !_client.IsConnected) return;
        await SaveServiceSettingsAsync();
    }

    private async void OnSaveDns(object sender, RoutedEventArgs e)
    {
        if (!_ready || EventsSuppressed || !_client.IsConnected) return;
        await SaveServiceSettingsAsync(includeDnsFields: true);
    }

    private async void OnTunStackChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_ready || EventsSuppressed || !_client.IsConnected) return;
        await SaveServiceSettingsAsync(actionLabel: Strings.T("settings_tun_saved"));
    }

    private async Task SaveServiceSettingsAsync(
        ushort? proxyPort = null,
        bool overrideProxyPort = false,
        string? actionLabel = null,
        bool includeDnsFields = false)
    {
        actionLabel ??= Strings.T("settings_saved");
        var next = new Settings
        {
            KillSwitch = KillSwitch.IsOn,
            AllowLan = AllowLanSwitch.IsOn,
            AutoConnect = AutoConnectSwitch.IsOn,
            ProxyPort = overrideProxyPort ? proxyPort : _current.ProxyPort,
            RemoteDns = includeDnsFields ? RemoteDnsBox.Text.Trim() : _current.RemoteDns,
            LocalDns = includeDnsFields
                ? (string.IsNullOrWhiteSpace(LocalDnsBox.Text) ? null : LocalDnsBox.Text.Trim())
                : _current.LocalDns,
            GeoipUrl = includeDnsFields
                ? (string.IsNullOrWhiteSpace(GeoIpUrlBox.Text) ? null : GeoIpUrlBox.Text.Trim())
                : _current.GeoipUrl,
            GeositeUrl = includeDnsFields
                ? (string.IsNullOrWhiteSpace(GeositeUrlBox.Text) ? null : GeositeUrlBox.Text.Trim())
                : _current.GeositeUrl,
            TunStack = (TunStackBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "mixed",
            TunIpv6 = TunIpv6Switch.IsOn,
            LastProfileId = _current.LastProfileId,
            LastMode = _current.LastMode,
        };

        try
        {
            var res = await _client.CallAsync<ApplyResult>("settings.set", next);
            _current = next;
            Status(true, res.Describe(actionLabel));
        }
        catch (Exception ex)
        {
            Log.Error("saving settings failed", ex);
            Status(false, ex.Message);
            await LoadAsync();
        }
    }

    private void OnStartWithWindowsToggled(object sender, RoutedEventArgs e)
    {
        if (!_ready || EventsSuppressed) return;
        try
        {
            Startup.SetEnabled(StartWithWindowsSwitch.IsOn);
            Status(true, Strings.T(StartWithWindowsSwitch.IsOn ? "settings_autostart_on" : "settings_autostart_off"));
        }
        catch (Exception ex)
        {
            Log.Error("updating startup entry failed", ex);
            Status(false, ex.Message);
            Interlocked.Increment(ref _suppressDepth);
            try
            {
                StartWithWindowsSwitch.IsOn = !StartWithWindowsSwitch.IsOn;
            }
            finally
            {
                Interlocked.Decrement(ref _suppressDepth);
            }
        }
    }

    private void OnLanguageChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_ready || EventsSuppressed) return;
        if (LanguageBox.SelectedItem is ComboBoxItem { Tag: string lang })
        {
            Strings.Language = lang;
        }
    }

    private void OnSentryToggled(object sender, RoutedEventArgs e)
    {
        if (!_ready || EventsSuppressed) return;
        UiSettings.Current.SentryEnabled = SentrySwitch.IsOn;
        UiSettings.Save();
        Status(true, Strings.T(SentrySwitch.IsOn ? "settings_sentry_on" : "settings_sentry_off"));
    }

    private async void OnReportBug(object sender, RoutedEventArgs e)
    {
        if (XamlRoot is not null)
        {
            await BugReportDialog.ShowAsync(XamlRoot);
        }
    }

    private void OnOpenLogs(object sender, RoutedEventArgs e)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = Log.Directory,
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            Log.Error("could not open the log folder", ex);
            Status(false, ex.Message);
        }
    }

    private void Status(bool success, string message)
    {
        StatusBar.Severity = success ? InfoBarSeverity.Success : InfoBarSeverity.Error;
        StatusBar.Message = message;
        StatusBar.IsOpen = true;
    }
}
