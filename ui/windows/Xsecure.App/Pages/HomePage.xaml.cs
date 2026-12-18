// SPDX-License-Identifier: MIT

using System.Collections.ObjectModel;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Xsecure.App.Ipc;

namespace Xsecure.App.Pages;

public sealed partial class HomePage : Page
{
    private readonly ServiceClient _client = ServiceClient.Instance;
    private readonly DispatcherQueueTimer _connTimer;
    private readonly DispatcherQueueTimer _uptimeTimer;
    private readonly ObservableCollection<ConnectionInfo> _connections = [];
    private DateTime? _connectedAt;
    private bool _ready;
    private bool _hooked;
    private bool _connecting;
    private bool _cancelling;
    private bool _loadingRouting;
    private bool _serviceDown;
    private bool _refreshing;
    private bool _windowVisible = true;
    private bool _initialized;
    private bool _syncingServer;
    private string? _lastProfileId;
    private int _pollBusy;

    public HomePage()
    {
        InitializeComponent();
        _ready = true;
        ConnectionsList.ItemsSource = _connections;

        _connTimer = DispatcherQueue.CreateTimer();
        _connTimer.Interval = TimeSpan.FromSeconds(2);
        _connTimer.Tick += async (_, _) => await PollConnectionsAsync();

        _uptimeTimer = DispatcherQueue.CreateTimer();
        _uptimeTimer.Interval = TimeSpan.FromSeconds(1);
        _uptimeTimer.Tick += (_, _) =>
        {
            if (_connectedAt.HasValue && _client.LastStatus?.State == "running")
            {
                UptimeText.Text = FormatUptime(DateTime.UtcNow - _connectedAt.Value);
            }
            else
            {
                UptimeText.Text = "—";
            }
        };

        Loaded += async (_, _) =>
        {
            ApplyLanguage();
            Hook();
            await RefreshAsync();
            if (_windowVisible) _connTimer.Start();
        };
        Unloaded += (_, _) =>
        {
            _connTimer.Stop();
            _uptimeTimer.Stop();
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
        _client.RoutingChanged += OnRoutingChanged;
        Strings.LanguageChanged += ApplyLanguage;
        MainWindow.WindowVisibilityToggled += OnWindowVisibilityChanged;
    }

    private void Unhook()
    {
        if (!_hooked) return;
        _hooked = false;
        _client.StatusChanged -= OnStatus;
        _client.TrafficChanged -= OnTraffic;
        _client.ConnectionChanged -= OnConnection;
        _client.RoutingChanged -= OnRoutingChanged;
        Strings.LanguageChanged -= ApplyLanguage;
        MainWindow.WindowVisibilityToggled -= OnWindowVisibilityChanged;
    }

    private void OnRoutingChanged() => _ = RefreshAsync();

    private void OnWindowVisibilityChanged(bool visible)
    {
        _windowVisible = visible;
        if (visible)
        {
            _connTimer.Start();
            _ = RefreshConnectionsAsync();
        }
        else
        {
            _connTimer.Stop();
        }
    }

    private void ApplyLanguage()
    {
        ServerBox.Header = Strings.T("home_server");
        RoutingBox.Header = Strings.T("home_routing");
        ModeBox.Header = Strings.T("home_mode");
        ModeTunItem.Content = Strings.T("home_mode_tun");
        ModeProxyItem.Content = Strings.T("home_mode_proxy");
        ProxyChipLabel.Text = Strings.T("home_proxy");

        LatencyTitle.Text = Strings.T("home_kpi_latency");
        DelaySubLabel.Text = Strings.T("home_delay_sub");
        SpeedTitle.Text = Strings.T("home_kpi_speed");
        TrafficTitle.Text = Strings.T("home_traffic");
        UptimeTitle.Text = Strings.T("home_kpi_uptime");
        UptimeSubLabel.Text = Strings.T("home_kpi_uptime_sub");

        RoutingSectionTitle.Text = Strings.T("home_section_routing");
        ConnectionsHeader.Text = Strings.T("home_connections");
        NoConnectionsText.Text = Strings.T("home_no_connections");
        KillSwitchBar.Title = Strings.T("ks_blocking_title");
        KillSwitchBar.Message = Strings.T("ks_blocking_message");
        UnblockTrafficButton.Content = Strings.T("btn_unblock");

        _ = UpdateServiceBannerAsync();
        if (_client.LastStatus is { } st) Apply(st);
        else UpdateProfileBadges(null);
    }

    private async Task UpdateServiceBannerAsync()
    {
        var state = await Task.Run(ServiceControl.QueryState);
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
        _ = UpdateServiceBannerAsync();
        Apply(new Status());
        UpRate.Text = DownRate.Text = DelayText.Text = UptimeText.Text = "—";
        UpTotal.Text = DownTotal.Text = "0 B";
        _connectedAt = null;
        if (_uptimeTimer.IsRunning) _uptimeTimer.Stop();
        _connections.Clear();
        ConnectionsCountText.Text = "0";
        NoConnectionsText.Visibility = Visibility.Visible;
    }

    private async Task RefreshAsync()
    {
        if (_refreshing) return;
        _refreshing = true;
        try
        {
            if (!_client.IsConnected)
            {
                _serviceDown = true;
                await UpdateServiceBannerAsync();
                ServiceBar.IsOpen = true;
                Apply(new Status());
                return;
            }

            ServiceBar.IsOpen = false;
            try
            {
                var statusTask = _client.StatusAsync();
                var profilesTask = _client.CallAsync<List<ProfileSummary>>("profiles.list");
                var routingTask = _client.CallAsync<RoutingSet>("routing.list");
                var settingsTask = _client.CallAsync<Settings>("settings.get");

                await Task.WhenAll(statusTask, profilesTask, routingTask, settingsTask);

                Apply(await statusTask);
                var settings = await settingsTask;
                if (!_initialized)
                {
                    // First load only: start from the last server and mode. Later refreshes keep the user's picks.
                    _initialized = true;
                    _lastProfileId = settings.LastProfileId;
                    ModeBox.SelectedItem = ModeBox.Items.OfType<ComboBoxItem>()
                        .FirstOrDefault(i => (string?)i.Tag == settings.LastMode) ?? ModeTunItem;
                }
                PopulateProfiles(await profilesTask);
                PopulateRouting(await routingTask);
                await RefreshConnectionsAsync();
            }
            catch (Exception ex)
            {
                Error(ex.Message);
            }
        }
        finally
        {
            _refreshing = false;
        }
    }

    private void PopulateProfiles(List<ProfileSummary> profiles)
    {
        var keep = (ServerBox.SelectedItem as ProfileSummary)?.Id ?? _client.LastStatus?.ActiveProfileId ?? _lastProfileId;
        var items = new List<ProfileSummary>(profiles.Count + 1);
        if (profiles.Count >= 2)
        {
            items.Add(new ProfileSummary { Id = "__auto__", Name = Strings.T("home_auto_fastest") });
        }
        items.AddRange(profiles);
        ServerBox.ItemsSource = items;
        ServerBox.SelectedItem = items.FirstOrDefault(p => p.Id == keep) ?? items.FirstOrDefault();
        ServerBox.PlaceholderText = Strings.T(items.Count == 0 ? "home_no_servers" : "home_pick_server");
        UpdateProfileBadges(_client.LastStatus);
    }

    private void OnServerChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_ready || _syncingServer) return;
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

        UpdateHeroCardHeader(status);
    }

    private void UpdateHeroCardHeader(Status? status)
    {
        var selected = ServerBox.SelectedItem as ProfileSummary;
        if (status?.IsActive == true)
        {
            HeroServerName.Text = !string.IsNullOrEmpty(selected?.Name)
                ? selected.Name
                : (!string.IsNullOrEmpty(status.ActiveProfileId) ? status.ActiveProfileId : Strings.T("state_running"));

            HeroSubtitle.Text = !string.IsNullOrEmpty(status.Detail)
                ? status.Detail
                : (!string.IsNullOrEmpty(selected?.Endpoint) ? selected.Endpoint : Strings.T("state_running"));
        }
        else
        {
            HeroServerName.Text = !string.IsNullOrEmpty(selected?.Name)
                ? selected.Name
                : Strings.T("home_ready_to_connect");

            HeroSubtitle.Text = !string.IsNullOrEmpty(selected?.Endpoint)
                ? selected.Endpoint
                : Strings.T("home_select_server");
        }
    }

    private void PopulateRouting(RoutingSet set)
    {
        _loadingRouting = true;
        try
        {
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

    // Skips a tick while the previous connections.list call is still running.
    private async Task PollConnectionsAsync()
    {
        if (Interlocked.Exchange(ref _pollBusy, 1) == 1) return;
        try
        {
            await RefreshConnectionsAsync();
        }
        finally
        {
            Interlocked.Exchange(ref _pollBusy, 0);
        }
    }

    private async Task RefreshConnectionsAsync()
    {
        if (!_client.IsConnected || _client.LastStatus?.State != "running")
        {
            _connections.Clear();
            ConnectionsCountText.Text = "0";
            NoConnectionsText.Visibility = Visibility.Visible;
            return;
        }

        try
        {
            var list = await _client.CallAsync<List<ConnectionInfo>>("connections.list");
            UpdateConnectionsIncremental(list);
            ConnectionsCountText.Text = _connections.Count.ToString();
            NoConnectionsText.Visibility = _connections.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        catch (Exception)
        {
            // Ignore transient polling failures.
        }
    }

    private void UpdateConnectionsIncremental(List<ConnectionInfo> incoming)
    {
        var incomingById = incoming.ToDictionary(c => c.Id);

        // 1. Remove connections no longer present
        for (var i = _connections.Count - 1; i >= 0; i--)
        {
            if (!incomingById.ContainsKey(_connections[i].Id))
            {
                _connections.RemoveAt(i);
            }
        }

        // 2. Add new or update existing
        var existingIds = _connections.Select(c => c.Id).ToHashSet();
        for (var i = 0; i < incoming.Count; i++)
        {
            var item = incoming[i];
            if (!existingIds.Contains(item.Id))
            {
                _connections.Insert(Math.Min(i, _connections.Count), item);
                existingIds.Add(item.Id);
            }
            else
            {
                var existingIdx = -1;
                for (var j = 0; j < _connections.Count; j++)
                {
                    if (_connections[j].Id == item.Id)
                    {
                        existingIdx = j;
                        break;
                    }
                }

                if (existingIdx >= 0)
                {
                    var current = _connections[existingIdx];
                    if (current.Upload != item.Upload || current.Download != item.Download ||
                        current.Rule != item.Rule || current.DstIp != item.DstIp || current.Host != item.Host)
                    {
                        _connections[existingIdx] = item;
                    }
                }
            }
        }
    }

    private void Apply(Status status)
    {
        StateText.Text = status.Label;
        var stateBrush = status.State switch
        {
            "running" => "SystemFillColorSuccessBrush",
            "failed" => "SystemFillColorCriticalBrush",
            "starting" or "reconnecting" => "SystemFillColorCautionBrush",
            _ => "TextFillColorTertiaryBrush",
        };

        StateDot.Fill = Theme.Brush(stateBrush);
        StatusHalo.Fill = Theme.Brush(stateBrush);
        StatusHalo.Opacity = status.State switch
        {
            "running" => 0.25,
            "starting" or "reconnecting" => 0.35,
            "failed" => 0.25,
            _ => 0.08,
        };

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

        KillSwitchBar.IsOpen = status.State == "failed" && status.KillSwitchBlocking;

        if (!string.IsNullOrEmpty(status.ActiveProfileId)
            && ServerBox.ItemsSource is IEnumerable<ProfileSummary> items
            && (ServerBox.SelectedItem as ProfileSummary)?.Id != status.ActiveProfileId)
        {
            var match = items.FirstOrDefault(p => p.Id == status.ActiveProfileId);
            if (match is not null)
            {
                _syncingServer = true;
                try
                {
                    ServerBox.SelectedItem = match;
                }
                finally
                {
                    _syncingServer = false;
                }
            }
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

        var isStartingOrReconnecting = status.State is "starting" or "reconnecting";
        ConnectingRing.IsActive = isStartingOrReconnecting;
        ConnectingRing.Visibility = isStartingOrReconnecting ? Visibility.Visible : Visibility.Collapsed;

        if (status.State == "starting" || isStartingOrReconnecting)
        {
            ConnectButton.Content = Strings.T("btn_cancel");
            ConnectButton.IsEnabled = _client.IsConnected && !_cancelling;
        }
        else if (status.State == "failed" && status.KillSwitchBlocking)
        {
            ConnectButton.Content = Strings.T("btn_unblock");
            ConnectButton.IsEnabled = _client.IsConnected && !_connecting && !_cancelling;
        }
        else
        {
            ConnectButton.Content = status.IsActive ? Strings.T("btn_disconnect") : Strings.T("btn_connect");
            ConnectButton.IsEnabled = _client.IsConnected && !_connecting;
        }

        DelayText.Text = status.DelayMs is { } d ? $"{d} ms" : "—";

        if (status.State == "running")
        {
            _connectedAt ??= DateTime.UtcNow;
            UptimeText.Text = FormatUptime(DateTime.UtcNow - _connectedAt.Value);
            if (!_uptimeTimer.IsRunning) _uptimeTimer.Start();
        }
        else
        {
            _connectedAt = null;
            if (_uptimeTimer.IsRunning) _uptimeTimer.Stop();
            UptimeText.Text = "—";
        }

        if (!status.IsActive)
        {
            UpRate.Text = DownRate.Text = "—";
            UpTotal.Text = DownTotal.Text = "0 B";
            _connections.Clear();
            ConnectionsCountText.Text = "0";
            NoConnectionsText.Visibility = Visibility.Visible;
        }
    }

    private static string FormatUptime(TimeSpan elapsed)
    {
        if (elapsed.TotalHours >= 1)
            return $"{(int)elapsed.TotalHours:D2}:{elapsed.Minutes:D2}:{elapsed.Seconds:D2}";
        return $"{elapsed.Minutes:D2}:{elapsed.Seconds:D2}";
    }

    private async void OnConnectClick(object sender, RoutedEventArgs e)
    {
        if (!_client.IsConnected) return;
        ErrorBar.IsOpen = false;

        // If a connect attempt is currently starting or reconnecting, allow immediate Cancel via disconnect.
        if (_connecting || _client.LastStatus?.State is "starting" or "reconnecting")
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

            if (current.IsActive || (current.State == "failed" && current.KillSwitchBlocking))
            {
                Log.Info("user asked to disconnect");
                await _client.CallAsync("disconnect");
            }
            else
            {
                if (ServerBox.SelectedItem is not ProfileSummary profile)
                {
                    Error(Strings.T("home_add_server_first"));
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

    private async void OnUnblockTrafficClick(object sender, RoutedEventArgs e)
    {
        if (!_client.IsConnected || _cancelling) return;
        UnblockTrafficButton.IsEnabled = false;
        try
        {
            Log.Info("user asked to unblock traffic after failed kill-switch state");
            await _client.CallAsync("disconnect");
            Apply(await _client.StatusAsync());
        }
        catch (Exception ex)
        {
            Log.Error("unblock disconnect failed", ex);
            Error(ex.Message);
        }
        finally
        {
            UnblockTrafficButton.IsEnabled = _client.IsConnected;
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
