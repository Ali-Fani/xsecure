// SPDX-License-Identifier: MIT

using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Xsecure.App.Ipc;

namespace Xsecure.App.Pages;

public sealed partial class HomePage : Page
{
    private readonly ServiceClient _client = ServiceClient.Instance;
    private readonly DispatcherQueueTimer _connTimer;
    private bool _ready;
    private bool _hooked;
    private bool _connecting;
    private bool _cancelling;
    private bool _loadingRouting;
    private bool _serviceDown;

    public HomePage()
    {
        InitializeComponent();
        _ready = true;
        _connTimer = DispatcherQueue.CreateTimer();
        _connTimer.Interval = TimeSpan.FromSeconds(2);
        _connTimer.Tick += async (_, _) => await RefreshConnectionsAsync();

        Loaded += async (_, _) =>
        {
            ApplyLanguage();
            Hook();
            await RefreshAsync();
            _connTimer.Start();
        };
        Unloaded += (_, _) =>
        {
            _connTimer.Stop();
            Unhook();
        };
    }

    private void Hook()
    {
        if (_hooked) return;
        _hooked = true;
        _client.StatusChanged += OnStatus;
        _client.TrafficChanged += OnTraffic;
        _client.ConnectionChanged += OnConnection;
        Strings.LanguageChanged += ApplyLanguage;
    }

    private void Unhook()
    {
        if (!_hooked) return;
        _hooked = false;
        _client.StatusChanged -= OnStatus;
        _client.TrafficChanged -= OnTraffic;
        _client.ConnectionChanged -= OnConnection;
        Strings.LanguageChanged -= ApplyLanguage;
    }

    private void ApplyLanguage()
    {
        ServerBox.Header = Strings.T("home_server");
        RoutingBox.Header = Strings.T("home_routing");
        ModeBox.Header = Strings.T("home_mode");
        ModeTunItem.Content = Strings.T("home_mode_tun");
        ModeProxyItem.Content = Strings.T("home_mode_proxy");
        TrafficHeader.Text = Strings.T("home_traffic");
        UploadLabel.Text = Strings.T("home_upload");
        DownloadLabel.Text = Strings.T("home_download");
        DelayLabel.Text = Strings.T("home_delay");
        DelaySubLabel.Text = Strings.T("home_delay_sub");
        ConnectionsHeader.Text = Strings.T("home_connections");
        NoConnectionsText.Text = Strings.T("home_no_connections");
        UpdateServiceBanner();
        if (_client.LastStatus is { } st) Apply(st);
        else UpdateProfileBadges(null);
    }

    private void UpdateServiceBanner()
    {
        var state = ServiceControl.QueryState();
        ServiceBar.Title = Strings.T("service_not_running");
        if (state == WinServiceState.NotInstalled)
        {
            ServiceBar.Message = Strings.T("svc_banner_not_installed");
            StartServiceButton.Content = Strings.T("btn_svc_install_start");
        }
        else
        {
            ServiceBar.Message = Strings.T("svc_banner_stopped");
            StartServiceButton.Content = Strings.T("btn_svc_start");
        }
    }

    private void OnStatus(Status status) => Apply(status);

    private void OnTraffic(Traffic traffic)
    {
        UpRate.Text = Format.Rate(traffic.UpBps);
        DownRate.Text = Format.Rate(traffic.DownBps);
        UpTotal.Text = Format.Bytes(traffic.UpTotal);
        DownTotal.Text = Format.Bytes(traffic.DownTotal);
    }

    private void OnConnection(bool connected)
    {
        ServiceBar.IsOpen = !connected;
        if (connected)
        {
            if (!_serviceDown) return;
            _serviceDown = false;
            _ = RefreshAsync();
            return;
        }

        _serviceDown = true;
        UpdateServiceBanner();
        Apply(new Status());
        UpRate.Text = DownRate.Text = DelayText.Text = "—";
        ConnectionsList.ItemsSource = null;
        NoConnectionsText.Visibility = Visibility.Visible;
    }

    private async Task RefreshAsync()
    {
        if (!_client.IsConnected)
        {
            _serviceDown = true;
            UpdateServiceBanner();
            ServiceBar.IsOpen = true;
            Apply(new Status());
            return;
        }

        ServiceBar.IsOpen = false;
        try
        {
            Apply(await _client.StatusAsync());
            await LoadProfilesAsync();
            await LoadRoutingAsync();
            await RefreshConnectionsAsync();
        }
        catch (Exception ex)
        {
            Error(ex.Message);
        }
    }

    private async Task LoadProfilesAsync()
    {
        var profiles = await _client.CallAsync<List<ProfileSummary>>("profiles.list");
        var keep = (ServerBox.SelectedItem as ProfileSummary)?.Id ?? _client.LastStatus?.ActiveProfileId;
        var items = new List<ProfileSummary>(profiles.Count + 1);
        if (profiles.Count >= 2)
        {
            items.Add(new ProfileSummary { Id = "__auto__", Name = Strings.T("home_auto_fastest") });
        }
        items.AddRange(profiles);
        ServerBox.ItemsSource = items;
        ServerBox.SelectedItem = items.FirstOrDefault(p => p.Id == keep) ?? items.FirstOrDefault();
        ServerBox.PlaceholderText = items.Count == 0 ? "No servers yet — import one on the Servers page" : "Pick a server";
        UpdateProfileBadges(_client.LastStatus);
    }

    private void OnServerChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_ready) return;
        UpdateProfileBadges(_client.LastStatus);
    }

    private void UpdateProfileBadges(Status? status)
    {
        if (!_ready) return;
        var selected = ServerBox.SelectedItem as ProfileSummary;

        var tcpOnly = (status?.IsActive == true && status.TcpOnly) || (selected?.TcpOnly == true);
        TcpOnlyChipText.Text = Strings.T("tcp_only_badge");
        TcpOnlyChip.Visibility = tcpOnly ? Visibility.Visible : Visibility.Collapsed;

        var engine = status?.IsActive == true && !string.IsNullOrEmpty(status.Engine)
            ? status.Engine
            : selected?.Engine;
        if (!string.IsNullOrEmpty(engine) && !string.Equals(engine, "sing-box", StringComparison.OrdinalIgnoreCase))
        {
            EngineChipText.Text = Strings.EngineLabel(engine);
            EngineChip.Visibility = Visibility.Visible;
        }
        else
        {
            EngineChip.Visibility = Visibility.Collapsed;
        }
    }

    private async Task LoadRoutingAsync()
    {
        _loadingRouting = true;
        try
        {
            var set = await _client.CallAsync<RoutingSet>("routing.list");
            var items = new List<RoutingProfile>
            {
                new() { Id = "", Name = Strings.T("home_no_routing") },
            };
            items.AddRange(set.Routing);
            RoutingBox.ItemsSource = items;
            RoutingBox.SelectedItem = items.FirstOrDefault(r => r.Id == (set.Active ?? "")) ?? items[0];
        }
        finally
        {
            _loadingRouting = false;
        }
    }

    private async void OnRoutingChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loadingRouting || !_client.IsConnected) return;
        if (RoutingBox.SelectedItem is not RoutingProfile rp) return;

        try
        {
            var res = await _client.CallAsync<ApplyResult>("routing.activate", new { id = rp.Id.Length == 0 ? null : rp.Id });
            Log.Info($"routing activated: {rp.Id} ({res.Applied})");
        }
        catch (Exception ex)
        {
            Error(ex.Message);
        }
    }

    private async Task RefreshConnectionsAsync()
    {
        if (!_client.IsConnected || _client.LastStatus?.State != "running")
        {
            ConnectionsList.ItemsSource = null;
            NoConnectionsText.Visibility = Visibility.Visible;
            return;
        }

        try
        {
            var list = await _client.CallAsync<List<ConnectionInfo>>("connections.list");
            ConnectionsList.ItemsSource = list;
            NoConnectionsText.Visibility = list.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        catch (Exception)
        {
            // Ignore transient polling failures.
        }
    }

    private void Apply(Status status)
    {
        StateText.Text = status.Label;
        StateDot.Fill = Theme.Brush(status.State switch
        {
            "running" => "SystemFillColorSuccessBrush",
            "failed" => "SystemFillColorCriticalBrush",
            "starting" or "reconnecting" => "SystemFillColorCautionBrush",
            _ => "TextFillColorTertiaryBrush",
        });

        DetailText.Text = status.Detail;
        DetailText.Visibility = status.Detail.Length == 0 ? Visibility.Collapsed : Visibility.Visible;

        if (!string.IsNullOrEmpty(status.Warning))
        {
            WarningBar.Message = status.Warning;
            WarningBar.IsOpen = true;
        }
        else
        {
            WarningBar.IsOpen = false;
        }

        if (status.State == "running" && status.Mode == "system_proxy" && status.ProxyPort is > 0)
        {
            ProxyChipText.Text = $"127.0.0.1:{status.ProxyPort}";
            ProxyChip.Visibility = Visibility.Visible;
        }
        else
        {
            ProxyChip.Visibility = Visibility.Collapsed;
        }
        UpdateProfileBadges(status);

        if (status.State == "starting")
        {
            ConnectButton.Content = Strings.T("btn_cancel");
            ConnectButton.IsEnabled = _client.IsConnected && !_cancelling;
        }
        else
        {
            ConnectButton.Content = status.IsActive ? Strings.T("btn_disconnect") : Strings.T("btn_connect");
            ConnectButton.IsEnabled = _client.IsConnected && !_connecting;
        }

        DelayText.Text = status.DelayMs is { } d ? $"{d} ms" : "—";
        if (!status.IsActive)
        {
            UpRate.Text = DownRate.Text = "—";
            UpTotal.Text = DownTotal.Text = "0 B";
            ConnectionsList.ItemsSource = null;
            NoConnectionsText.Visibility = Visibility.Visible;
        }
    }

    private async void OnConnectClick(object sender, RoutedEventArgs e)
    {
        if (!_client.IsConnected) return;
        ErrorBar.IsOpen = false;

        // If a connect attempt is currently starting, allow immediate Cancel via disconnect.
        if (_connecting || _client.LastStatus?.State == "starting")
        {
            if (_cancelling) return;
            _cancelling = true;
            ConnectButton.IsEnabled = false;
            try
            {
                Log.Info("user asked to cancel connect");
                await _client.CallAsync("disconnect");
                Apply(await _client.StatusAsync());
            }
            catch (Exception ex)
            {
                Log.Error("cancel failed", ex);
                Error(ex.Message);
            }
            finally
            {
                _cancelling = false;
                if (_client.LastStatus is { } st) Apply(st);
            }
            return;
        }

        _connecting = true;
        try
        {
            var current = await _client.StatusAsync();
            Apply(current);

            if (current.IsActive)
            {
                Log.Info("user asked to disconnect");
                await _client.CallAsync("disconnect");
            }
            else
            {
                if (ServerBox.SelectedItem is not ProfileSummary profile)
                {
                    Error("Add a server first (Servers page), then connect.");
                    return;
                }

                var mode = (ModeBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "tun";
                Log.Info($"user asked to connect: profile {profile.Id} mode {mode}");
                ConnectButton.Content = Strings.T("btn_cancel");
                await _client.CallAsync("connect", new { profile_id = profile.Id, mode });
            }

            Apply(await _client.StatusAsync());
            await RefreshConnectionsAsync();
        }
        catch (Exception ex)
        {
            if (!_cancelling && !ex.Message.Contains("cancelled", StringComparison.OrdinalIgnoreCase))
            {
                Log.Error("connect/disconnect from the UI failed", ex);
                Error(ex.Message);
            }
        }
        finally
        {
            _connecting = false;
            if (_client.LastStatus is { } st) Apply(st);
            else ConnectButton.IsEnabled = _client.IsConnected;
        }
    }

    private async void OnStartServiceClick(object sender, RoutedEventArgs e)
    {
        StartServiceButton.IsEnabled = false;
        try
        {
            var res = await ServiceControl.StartOrInstallElevatedAsync();
            if (res.Ok)
            {
                ServiceBar.Message = Strings.T("svc_starting");
            }
            else
            {
                ServiceBar.Message = res.ErrorMessage ?? Strings.T("svc_start_failed_title");
            }
        }
        finally
        {
            StartServiceButton.IsEnabled = true;
        }
    }

    private void Error(string message)
    {
        ErrorBar.Message = message;
        ErrorBar.IsOpen = true;
    }
}
