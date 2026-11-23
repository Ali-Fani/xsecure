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
    private bool _loading = true;
    private bool _svcBusy;

    public SettingsPage()
    {
        InitializeComponent();
        _ready = true;
        Loaded += async (_, _) =>
        {
            LogPathText.Text = Log.FilePath;
            _client.ConnectionChanged += OnConnection;
            _client.StatusChanged += OnStatusChanged;
            Strings.LanguageChanged += ApplyLanguage;
            ApplyLanguage();
            await LoadAsync();
        };
        Unloaded += (_, _) =>
        {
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
        GeoIpUrlBox.Header = Strings.T("settings_geoip_url");
        GeositeUrlBox.Header = Strings.T("settings_geosite_url");
        SaveDnsButton.Content = Strings.T("btn_save_dns");
        LanguageBox.Header = Strings.T("settings_language");
        ServiceHeader.Text = Strings.T("settings_service_header");
        OpenLogsButton.Content = Strings.T("btn_open_logs");
        ProxyStatusText.Text = SystemProxy.StatusSummary();
        RefreshServiceControls();
    }

    private void OnConnection(bool connected) => _ = LoadAsync();

    private void OnStatusChanged(Status _) => ProxyStatusText.Text = SystemProxy.StatusSummary();

    private async Task LoadAsync()
    {
        _loading = true;
        try
        {
            var ui = UiSettings.Current;
            MinimizeToTraySwitch.IsOn = ui.MinimizeToTray;
            StartWithWindowsSwitch.IsOn = Startup.IsEnabled();
            NotificationsSwitch.IsOn = ui.NotificationsEnabled;
            AutoSystemProxySwitch.IsOn = ui.AutoSetSystemProxy;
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
            SetServiceControlsEnabled(true);
            ServiceText.Text = "Connected to the xsecure service.";
        }
        catch (Exception ex)
        {
            Log.Error("loading settings failed", ex);
            ServiceText.Text = "Service error: " + ex.Message;
            SetServiceControlsEnabled(false);
        }
        finally
        {
            _loading = false;
            RefreshServiceControls();
        }
    }

    private void RefreshServiceControls()
    {
        var state = ServiceControl.QueryState();
        var exe = ServiceControl.FindServiceExe();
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
            FlowDirection = Strings.IsRtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight,
            XamlRoot = XamlRoot,
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

        await RunServiceActionAsync(ServiceControl.UninstallElevatedAsync, Strings.T("svc_action_uninstalled"));
    }

    private async Task RunServiceActionAsync(Func<Task<ServiceActionResult>> action, string successMessage)
    {
        _svcBusy = true;
        RefreshServiceControls();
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
            RefreshServiceControls();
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
    }

    private void OnUiSettingToggled(object sender, RoutedEventArgs e)
    {
        if (!_ready || _loading) return;
        var ui = UiSettings.Current;
        ui.MinimizeToTray = MinimizeToTraySwitch.IsOn;
        ui.NotificationsEnabled = NotificationsSwitch.IsOn;
        ui.AutoSetSystemProxy = AutoSystemProxySwitch.IsOn;
        UiSettings.Save();
        SystemProxy.Reapply();
        ProxyStatusText.Text = SystemProxy.StatusSummary();
        Status(true, "UI settings saved.");
    }

    private async void OnSaveProxy(object sender, RoutedEventArgs e)
    {
        if (!_ready || _loading) return;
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
            Status(true, "Local proxy settings saved (start the service to change the listen port).");
            return;
        }

        var rawPort = ProxyPortBox.Text.Trim();
        ushort? port = null;
        if (rawPort.Length > 0)
        {
            if (!ushort.TryParse(rawPort, out var parsed) || parsed < 1024)
            {
                Status(false, "Proxy port must be a number between 1024 and 65535 (or empty for automatic).");
                return;
            }
            port = parsed;
        }

        await SaveServiceSettingsAsync(port, overrideProxyPort: true, actionLabel: "System proxy settings saved");
    }

    private async void OnSettingToggled(object sender, RoutedEventArgs e)
    {
        if (!_ready || _loading || !_client.IsConnected) return;
        await SaveServiceSettingsAsync();
    }

    private async void OnSaveDns(object sender, RoutedEventArgs e)
    {
        if (!_ready || _loading || !_client.IsConnected) return;
        await SaveServiceSettingsAsync();
    }

    private async Task SaveServiceSettingsAsync(
        ushort? proxyPort = null,
        bool overrideProxyPort = false,
        string actionLabel = "Settings saved")
    {
        var next = new Settings
        {
            KillSwitch = KillSwitch.IsOn,
            AllowLan = AllowLanSwitch.IsOn,
            AutoConnect = AutoConnectSwitch.IsOn,
            ProxyPort = overrideProxyPort ? proxyPort : _current.ProxyPort,
            RemoteDns = RemoteDnsBox.Text.Trim(),
            LocalDns = string.IsNullOrWhiteSpace(LocalDnsBox.Text) ? null : LocalDnsBox.Text.Trim(),
            GeoipUrl = string.IsNullOrWhiteSpace(GeoIpUrlBox.Text) ? null : GeoIpUrlBox.Text.Trim(),
            GeositeUrl = string.IsNullOrWhiteSpace(GeositeUrlBox.Text) ? null : GeositeUrlBox.Text.Trim(),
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
        if (!_ready || _loading) return;
        try
        {
            Startup.SetEnabled(StartWithWindowsSwitch.IsOn);
            Status(true, StartWithWindowsSwitch.IsOn ? "Will start with Windows." : "Removed from Windows startup.");
        }
        catch (Exception ex)
        {
            Log.Error("updating startup entry failed", ex);
            Status(false, ex.Message);
            _loading = true;
            StartWithWindowsSwitch.IsOn = !StartWithWindowsSwitch.IsOn;
            _loading = false;
        }
    }

    private void OnLanguageChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_ready || _loading) return;
        if (LanguageBox.SelectedItem is ComboBoxItem { Tag: string lang })
        {
            Strings.Language = lang;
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
