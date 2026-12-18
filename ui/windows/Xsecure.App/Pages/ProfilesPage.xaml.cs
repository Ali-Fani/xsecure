// SPDX-License-Identifier: MIT

using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using WinRT.Interop;
using Xsecure.App.Ipc;

namespace Xsecure.App.Pages;

public sealed partial class ProfilesPage : Page
{
    private readonly ServiceClient _client = ServiceClient.Instance;
    private List<ProfileSummary> _all = [];
    private bool _ready;
    private bool _hooked;
    private bool _busy;
    private bool _populatingFilters;
    private bool _showingOfflineNotice;

    // Filter sentinel for "All groups": the label is localized, the value never is.
    private const string AllGroupsValue = "";
    private sealed record GroupOption(string Value, string Label);

    public ProfilesPage()
    {
        InitializeComponent();
        _ready = true;
        Loaded += async (_, _) =>
        {
            ApplyLanguage();
            if (!_hooked)
            {
                _hooked = true;
                Strings.LanguageChanged += ApplyLanguage;
                _client.ConnectionChanged += OnConnection;
            }
            await LoadAsync();
        };
        Unloaded += (_, _) =>
        {
            if (!_hooked) return;
            _hooked = false;
            Strings.LanguageChanged -= ApplyLanguage;
            _client.ConnectionChanged -= OnConnection;
        };
    }

    private void OnConnection(bool connected) => _ = LoadAsync();

    private void ApplyLanguage()
    {
        ImportButton.Content = Strings.T("btn_import");
        PasteButton.Content = Strings.T("btn_paste");
        ImportFileButton.Content = Strings.T("btn_import_file");
        AddTorPsiphonButton.Content = Strings.T("btn_add_tor_psiphon");
        ClearButton.Content = Strings.T("btn_clear");
        PingButton.Content = Strings.T("btn_test_all");
        RefreshButton.Content = Strings.T("btn_refresh");
        EmptyText.Text = Strings.T("profiles_empty");
        if (_ready)
        {
            FillGroupBox(SelectedGroup());
            RefreshRowButtons(ProfileList);
            ApplyFilterAndSort();
        }
    }

    private string? SelectedGroup() => (GroupBox.SelectedItem as GroupOption)?.Value;

    private void FillGroupBox(string? keepValue)
    {
        _populatingFilters = true;
        try
        {
            var options = new List<GroupOption> { new(AllGroupsValue, Strings.T("profiles_all_groups")) };
            options.AddRange(_all.Select(p => p.Group).Where(g => !string.IsNullOrEmpty(g)).Distinct()!.Cast<string>().OrderBy(g => g).Select(g => new GroupOption(g, g)));
            GroupBox.ItemsSource = options;
            GroupBox.SelectedItem = options.FirstOrDefault(o => o.Value == keepValue) ?? options[0];
        }
        finally
        {
            _populatingFilters = false;
        }
    }

    // Row buttons live in the ListView template, so their text is set per container, not in ApplyLanguage directly.
    private void RefreshRowButtons(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is Button button && button.Tag is string) ApplyRowButton(button);
            else RefreshRowButtons(child);
        }
    }

    private static void ApplyRowButton(Button? button)
    {
        if (button is null || button.DataContext is not ProfileSummary profile || button.Tag is not string kind) return;
        var (label, namedFormat) = kind switch
        {
            "copy" => (Strings.T("profiles_copy_link"), Strings.T("profiles_copy_link_named")),
            "qr" => (Strings.T("profiles_qr"), Strings.T("profiles_qr_named")),
            _ => (Strings.T("profiles_remove"), Strings.T("profiles_remove_named")),
        };
        button.Content = label;
        AutomationProperties.SetName(button, string.Format(namedFormat, profile.Name));
    }

    private void OnRowButtonLoaded(object sender, RoutedEventArgs e) => ApplyRowButton(sender as Button);

    private void OnRowButtonContextChanged(FrameworkElement sender, DataContextChangedEventArgs args) => ApplyRowButton(sender as Button);

    private async Task LoadAsync()
    {
        if (!_client.IsConnected)
        {
            _all = [];
            FillGroupBox(null);
            ApplyFilterAndSort();
            ImportBar.Severity = InfoBarSeverity.Informational;
            ImportBar.Message = Strings.T("service_not_running");
            ImportBar.IsOpen = true;
            _showingOfflineNotice = true;
            return;
        }

        if (_showingOfflineNotice)
        {
            ImportBar.IsOpen = false;
            _showingOfflineNotice = false;
        }

        try
        {
            _all = await _client.CallAsync<List<ProfileSummary>>("profiles.list");
            FillGroupBox(SelectedGroup());
            ApplyFilterAndSort();
        }
        catch (Exception ex)
        {
            ShowImport(false, string.Format(Strings.T("profiles_load_failed"), ex.Message));
        }
    }

    private void ApplyFilterAndSort()
    {
        if (!_ready) return;

        var query = SearchBox.Text.Trim();
        var group = SelectedGroup();
        var filtered = _all.Where(p =>
            (string.IsNullOrEmpty(group) || p.Group == group) &&
            (query.Length == 0 ||
             p.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
             p.Server.Contains(query, StringComparison.OrdinalIgnoreCase) ||
             p.Protocol.Contains(query, StringComparison.OrdinalIgnoreCase)));

        var sortTag = (SortBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "default";
        var list = sortTag switch
        {
            "name" => filtered.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            "latency" => filtered.OrderBy(p => p.LatencyMs ?? int.MaxValue).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            _ => filtered.ToList(),
        };

        ProfileList.ItemsSource = list;
        CountText.Text = list.Count == _all.Count
            ? $"{Strings.T("nav_servers")} ({_all.Count})"
            : $"{Strings.T("nav_servers")} ({list.Count}/{_all.Count})";
        EmptyText.Visibility = list.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        PingButton.IsEnabled = list.Count > 0;
        UrlTestButton.IsEnabled = list.Count > 0;
        AddTorPsiphonButton.IsEnabled = _client.IsConnected && !_busy;
    }

    private void OnFilterChanged(object sender, object e)
    {
        if (!_ready || _populatingFilters) return;
        ApplyFilterAndSort();
    }

    private async void OnImport(object sender, RoutedEventArgs e) => await ImportTextAsync(ImportBox.Text.Trim(), clearBox: true);

    private async Task ImportTextAsync(string text, bool clearBox)
    {
        if (_busy || text.Length == 0) return;
        if (!_client.IsConnected)
        {
            ShowImport(false, Strings.T("service_not_running"));
            return;
        }

        _busy = true;
        ImportButton.IsEnabled = false;
        try
        {
            var result = await _client.CallAsync<ImportResult>("profiles.import", new { text });
            Log.Info($"import: {result.Added.Count} added, {result.Duplicates} duplicates, {result.Errors.Count} rejected");
            var parts = new List<string>();
            if (result.Added.Count > 0) parts.Add(string.Format(Strings.T("profiles_added"), result.Added.Count));
            if (result.Duplicates > 0) parts.Add(string.Format(Strings.T("profiles_duplicates"), result.Duplicates));
            if (result.Errors.Count > 0) parts.Add(string.Format(Strings.T("profiles_rejected"), result.Errors.Count, string.Join("; ", result.Errors.Take(4))));

            ShowImport(result.Errors.Count == 0 && (result.Added.Count > 0 || result.Duplicates > 0),
                parts.Count == 0 ? Strings.T("profiles_nothing_imported") : string.Join(" ", parts));
            if (clearBox && result.Added.Count > 0) ImportBox.Text = "";
            await LoadAsync();
        }
        catch (Exception ex)
        {
            ShowImport(false, ex.Message);
        }
        finally
        {
            _busy = false;
            ImportButton.IsEnabled = _client.IsConnected;
            AddTorPsiphonButton.IsEnabled = _client.IsConnected;
        }
    }

    private async void OnPasteClipboard(object sender, RoutedEventArgs e)
    {
        try
        {
            var pkg = Clipboard.GetContent();
            if (!pkg.Contains(StandardDataFormats.Text))
            {
                ShowImport(false, Strings.T("profiles_clipboard_empty"));
                return;
            }
            var text = (await pkg.GetTextAsync()).Trim();
            if (text.Length == 0) return;
            ImportBox.Text = text;
            await ImportTextAsync(text, clearBox: true);
        }
        catch (Exception ex)
        {
            ShowImport(false, ex.Message);
        }
    }

    private async void OnImportFile(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker();
            InitializeWithWindow.Initialize(picker, MainWindow.MainHwnd);
            picker.FileTypeFilter.Add(".conf");
            picker.FileTypeFilter.Add(".ovpn");
            picker.FileTypeFilter.Add(".txt");
            var file = await picker.PickSingleFileAsync();
            if (file is null) return;
            var text = await File.ReadAllTextAsync(file.Path);
            await ImportTextAsync(text, clearBox: false);
        }
        catch (Exception ex)
        {
            ShowImport(false, ex.Message);
        }
    }

    private async void OnAddTorPsiphon(object sender, RoutedEventArgs e)
    {
        if (!_ready || _busy) return;
        if (!_client.IsConnected)
        {
            ShowImport(false, Strings.T("service_not_running"));
            return;
        }

        var torRadio = new RadioButton { Content = Strings.T("tor_kind_tor"), GroupName = "SidecarKind", IsChecked = true };
        var psiphonRadio = new RadioButton { Content = Strings.T("tor_kind_psiphon"), GroupName = "SidecarKind" };
        var openconnectRadio = new RadioButton { Content = Strings.T("tor_kind_openconnect"), GroupName = "SidecarKind" };
        var kindRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16 };
        kindRow.Children.Add(torRadio);
        kindRow.Children.Add(psiphonRadio);
        kindRow.Children.Add(openconnectRadio);

        var directRadio = new RadioButton { Content = Strings.T("tor_mode_direct"), GroupName = "TorMode", IsChecked = true };
        var bridgesRadio = new RadioButton { Content = Strings.T("tor_mode_bridges"), GroupName = "TorMode" };
        var modeRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16 };
        modeRow.Children.Add(directRadio);
        modeRow.Children.Add(bridgesRadio);

        var bridgesBox = new TextBox
        {
            Header = Strings.T("tor_bridges_label"),
            PlaceholderText = Strings.T("tor_bridges_placeholder"),
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            Height = 110,
            FontFamily = new FontFamily("Consolas"),
            Visibility = Visibility.Collapsed,
        };
        var torNameBox = new TextBox
        {
            Header = Strings.T("tor_name_label"),
            PlaceholderText = Strings.T("tor_name_placeholder"),
        };

        var torPanel = new StackPanel { Spacing = 10 };
        torPanel.Children.Add(new TextBlock { Text = Strings.T("tor_mode_label"), Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"] });
        torPanel.Children.Add(modeRow);
        torPanel.Children.Add(bridgesBox);
        torPanel.Children.Add(torNameBox);

        var regionBox = new TextBox
        {
            Header = Strings.T("psiphon_region_label"),
            PlaceholderText = Strings.T("psiphon_region_placeholder"),
            MaxLength = 8,
        };
        var psiphonNameBox = new TextBox
        {
            Header = Strings.T("tor_name_label"),
            PlaceholderText = Strings.T("psiphon_name_placeholder"),
        };
        var psiphonPanel = new StackPanel { Spacing = 10, Visibility = Visibility.Collapsed };
        psiphonPanel.Children.Add(regionBox);
        psiphonPanel.Children.Add(psiphonNameBox);

        var ocHostBox = new TextBox
        {
            Header = Strings.T("oc_host_label"),
            PlaceholderText = Strings.T("oc_host_placeholder"),
        };
        var ocPortBox = new TextBox
        {
            Header = Strings.T("oc_port_label"),
            PlaceholderText = "443",
            Text = "443",
        };
        var ocProtocolBox = new ComboBox
        {
            Header = Strings.T("oc_protocol_label"),
            HorizontalAlignment = HorizontalAlignment.Stretch,
        };
        ocProtocolBox.Items.Add(new ComboBoxItem { Content = "AnyConnect", Tag = "anyconnect" });
        ocProtocolBox.Items.Add(new ComboBoxItem { Content = "GlobalProtect", Tag = "gp" });
        ocProtocolBox.Items.Add(new ComboBoxItem { Content = "Fortinet", Tag = "fortinet" });
        ocProtocolBox.Items.Add(new ComboBoxItem { Content = "Pulse", Tag = "pulse" });
        ocProtocolBox.SelectedIndex = 0;

        var ocUserBox = new TextBox
        {
            Header = Strings.T("oc_user_label"),
            PlaceholderText = Strings.T("oc_user_placeholder"),
        };
        var ocPassBox = new PasswordBox
        {
            Header = Strings.T("oc_pass_label"),
        };
        var ocAuthGroupBox = new TextBox
        {
            Header = Strings.T("oc_authgroup_label"),
            PlaceholderText = Strings.T("oc_authgroup_placeholder"),
        };
        var ocServerCertBox = new TextBox
        {
            Header = Strings.T("oc_servercert_label"),
            PlaceholderText = Strings.T("oc_servercert_placeholder"),
        };
        var ocNameBox = new TextBox
        {
            Header = Strings.T("tor_name_label"),
            PlaceholderText = Strings.T("oc_name_placeholder"),
        };

        var openconnectPanel = new StackPanel { Spacing = 10, Visibility = Visibility.Collapsed };
        openconnectPanel.Children.Add(ocHostBox);
        openconnectPanel.Children.Add(ocPortBox);
        openconnectPanel.Children.Add(ocProtocolBox);
        openconnectPanel.Children.Add(ocUserBox);
        openconnectPanel.Children.Add(ocPassBox);
        openconnectPanel.Children.Add(ocAuthGroupBox);
        openconnectPanel.Children.Add(ocServerCertBox);
        openconnectPanel.Children.Add(ocNameBox);

        var errorText = new TextBlock
        {
            Foreground = Theme.Brush("SystemFillColorCriticalBrush"),
            TextWrapping = TextWrapping.Wrap,
            Visibility = Visibility.Collapsed,
        };

        void SyncVisibility()
        {
            var isTor = torRadio.IsChecked == true;
            var isPsiphon = psiphonRadio.IsChecked == true;
            var isOpenConnect = openconnectRadio.IsChecked == true;
            torPanel.Visibility = isTor ? Visibility.Visible : Visibility.Collapsed;
            psiphonPanel.Visibility = isPsiphon ? Visibility.Visible : Visibility.Collapsed;
            openconnectPanel.Visibility = isOpenConnect ? Visibility.Visible : Visibility.Collapsed;
            bridgesBox.Visibility = bridgesRadio.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            errorText.Visibility = Visibility.Collapsed;
        }

        torRadio.Checked += (_, _) => SyncVisibility();
        psiphonRadio.Checked += (_, _) => SyncVisibility();
        openconnectRadio.Checked += (_, _) => SyncVisibility();
        directRadio.Checked += (_, _) => SyncVisibility();
        bridgesRadio.Checked += (_, _) => SyncVisibility();

        var root = new StackPanel { Spacing = 12, MinWidth = 380 };
        root.Children.Add(kindRow);
        root.Children.Add(torPanel);
        root.Children.Add(psiphonPanel);
        root.Children.Add(openconnectPanel);
        root.Children.Add(errorText);

        string? builtUri = null;
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = Strings.T("tor_psiphon_title"),
            Content = new ScrollViewer
            {
                Content = root,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            },
            PrimaryButtonText = Strings.T("btn_add"),
            CloseButtonText = Strings.T("btn_cancel"),
            DefaultButton = ContentDialogButton.Primary,
        };

        dialog.PrimaryButtonClick += (_, args) =>
        {
            var (uri, err) = torRadio.IsChecked == true
                ? BuildTorUri(bridgesRadio.IsChecked == true, bridgesBox.Text, torNameBox.Text)
                : psiphonRadio.IsChecked == true
                    ? BuildPsiphonUri(regionBox.Text, psiphonNameBox.Text)
                    : BuildOpenConnectUri(
                        ocHostBox.Text,
                        ocPortBox.Text,
                        (ocProtocolBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "anyconnect",
                        ocUserBox.Text,
                        ocPassBox.Password,
                        ocAuthGroupBox.Text,
                        ocServerCertBox.Text,
                        ocNameBox.Text);
            if (err is not null)
            {
                errorText.Text = err;
                errorText.Visibility = Visibility.Visible;
                args.Cancel = true;
                return;
            }
            builtUri = uri;
        };

        if (await DialogGuard.ShowAsync(dialog) == ContentDialogResult.Primary && !string.IsNullOrEmpty(builtUri))
        {
            await ImportTextAsync(builtUri, clearBox: false);
        }
    }

    private static (string? Uri, string? Error) BuildTorUri(bool useBridges, string rawBridges, string rawName)
    {
        var name = rawName.Trim();
        if (name.Any(char.IsControl))
        {
            return (null, Strings.T("tor_err_bad_name"));
        }

        string uri;
        if (!useBridges)
        {
            uri = "tor://direct";
        }
        else
        {
            var lines = rawBridges
                .Split(["\r\n", "\n", "\r"], StringSplitOptions.None)
                .Select(l => l.Trim())
                .Where(l => l.Length > 0)
                .ToList();
            if (lines.Count == 0)
            {
                return (null, Strings.T("tor_err_no_bridges"));
            }

            var encoded = new List<string>(lines.Count);
            foreach (var line in lines)
            {
                if (line.Any(c => char.IsControl(c) || c is '\0' or '"' or '\'' or '\\'))
                {
                    return (null, Strings.T("tor_err_bad_bridge"));
                }
                var stripped = line.StartsWith("Bridge ", StringComparison.OrdinalIgnoreCase)
                    ? line[7..].Trim()
                    : line;
                if (stripped.Length == 0)
                {
                    return (null, Strings.T("tor_err_no_bridges"));
                }
                encoded.Add("bridge=" + Uri.EscapeDataString(stripped));
            }
            uri = "tor://bridges?" + string.Join("&", encoded);
        }

        if (name.Length > 0)
        {
            uri += "#" + Uri.EscapeDataString(name);
        }
        return (uri, null);
    }

    private static (string? Uri, string? Error) BuildPsiphonUri(string rawRegion, string rawName)
    {
        var name = rawName.Trim();
        if (name.Any(char.IsControl))
        {
            return (null, Strings.T("tor_err_bad_name"));
        }

        var region = rawRegion.Trim();
        string host;
        if (region.Length == 0 || region.Equals("auto", StringComparison.OrdinalIgnoreCase))
        {
            host = "auto";
        }
        else
        {
            var upper = region.ToUpperInvariant();
            if (upper.Length != 2 || upper[0] is < 'A' or > 'Z' || upper[1] is < 'A' or > 'Z')
            {
                return (null, Strings.T("psiphon_err_region"));
            }
            host = upper;
        }

        var uri = $"psiphon://{host}";
        if (name.Length > 0)
        {
            uri += "#" + Uri.EscapeDataString(name);
        }
        return (uri, null);
    }

    private static bool IsCleanOpenConnectField(string value) =>
        !value.StartsWith('-')
        && !value.Any(c => char.IsControl(c) || c is '"' or '\'');

    private static (string? Uri, string? Error) BuildOpenConnectUri(
        string rawHost,
        string rawPort,
        string protocol,
        string rawUser,
        string rawPass,
        string rawAuthGroup,
        string rawServerCert,
        string rawName)
    {
        var host = rawHost.Trim();
        var isBracketedV6 = host.StartsWith('[') && host.EndsWith(']') && host.Length > 2;
        var hostInner = isBracketedV6 ? host[1..^1] : host;
        if (hostInner.Length == 0
            || hostInner.StartsWith('-')
            || hostInner.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is '"' or '\'' or '/' or '@' or '?' or '#' or '\\' or '[' or ']'))
        {
            return (null, Strings.T("oc_err_bad_host"));
        }

        var portText = rawPort.Trim();
        if (portText.Length == 0) portText = "443";
        if (!ushort.TryParse(portText, out var port) || port == 0)
        {
            return (null, Strings.T("oc_err_bad_port"));
        }

        var user = rawUser.Trim();
        var authGroup = rawAuthGroup.Trim();
        var serverCert = rawServerCert.Trim();
        if ((user.Length > 0 && !IsCleanOpenConnectField(user))
            || (authGroup.Length > 0 && !IsCleanOpenConnectField(authGroup))
            || (serverCert.Length > 0 && !IsCleanOpenConnectField(serverCert)))
        {
            return (null, Strings.T("oc_err_bad_field"));
        }

        if (rawPass.Any(char.IsControl))
        {
            return (null, Strings.T("oc_err_bad_pass"));
        }

        var name = rawName.Trim();
        if (name.Any(c => char.IsControl(c) || c is '"' or '\''))
        {
            return (null, Strings.T("tor_err_bad_name"));
        }

        var userInfo = "";
        if (user.Length > 0 && rawPass.Length > 0)
        {
            userInfo = $"{Uri.EscapeDataString(user)}:{Uri.EscapeDataString(rawPass)}@";
        }
        else if (user.Length > 0)
        {
            userInfo = $"{Uri.EscapeDataString(user)}@";
        }
        else if (rawPass.Length > 0)
        {
            userInfo = $":{Uri.EscapeDataString(rawPass)}@";
        }

        var hostPart = isBracketedV6 ? $"[{hostInner}]" : Uri.EscapeDataString(hostInner);
        var query = new List<string>();
        if (!string.IsNullOrEmpty(protocol))
        {
            query.Add("protocol=" + Uri.EscapeDataString(protocol));
        }
        if (authGroup.Length > 0)
        {
            query.Add("authgroup=" + Uri.EscapeDataString(authGroup));
        }
        if (serverCert.Length > 0)
        {
            query.Add("servercert=" + Uri.EscapeDataString(serverCert));
        }

        var uri = $"openconnect://{userInfo}{hostPart}:{port}";
        if (query.Count > 0)
        {
            uri += "?" + string.Join("&", query);
        }
        if (name.Length > 0)
        {
            uri += "#" + Uri.EscapeDataString(name);
        }
        return (uri, null);
    }

    private void OnClear(object sender, RoutedEventArgs e) => ImportBox.Text = "";

    private async void OnCopyLink(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProfileSummary profile) return;
        if (!_client.IsConnected)
        {
            ShowImport(false, Strings.T("service_not_running"));
            return;
        }
        try
        {
            var res = await _client.CallAsync<ExportResult>("profiles.export", new { id = profile.Id });
            var pkg = new DataPackage();
            pkg.SetText(res.Link);
            // Keep the share link (a credential) out of clipboard history and cloud sync.
            Clipboard.SetContentWithOptions(pkg, new ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false });
            ShowImport(true, string.Format(Strings.T("profiles_copied_link"), profile.Name));
        }
        catch (Exception ex)
        {
            ShowImport(false, ex.Message);
        }
    }

    private async void OnShowQr(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProfileSummary profile) return;
        if (!_client.IsConnected)
        {
            ShowImport(false, Strings.T("service_not_running"));
            return;
        }
        try
        {
            var res = await _client.CallAsync<ExportResult>("profiles.export", new { id = profile.Id });
            var bmp = QrCode.RenderBitmap(res.Link);
            var panel = new StackPanel { Spacing = 12 };
            panel.Children.Add(new Border
            {
                Background = new SolidColorBrush(Colors.White),
                Padding = new Thickness(12),
                CornerRadius = new CornerRadius(8),
                HorizontalAlignment = HorizontalAlignment.Center,
                Child = new Image
                {
                    Source = bmp,
                    Width = bmp.PixelWidth,
                    Height = bmp.PixelHeight,
                    MaxWidth = 360,
                    MaxHeight = 360,
                    Stretch = Stretch.Uniform,
                },
            });
            panel.Children.Add(new TextBox
            {
                Text = res.Link,
                IsReadOnly = true,
                TextWrapping = TextWrapping.Wrap,
            });
            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = profile.Name,
                Content = panel,
                CloseButtonText = Strings.T("profiles_close"),
            };
            await DialogGuard.ShowAsync(dialog);
        }
        catch (Exception ex)
        {
            ShowImport(false, ex.Message);
        }
    }

    private async void OnRemove(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ProfileSummary profile) return;
        if (!_client.IsConnected)
        {
            ShowImport(false, Strings.T("service_not_running"));
            return;
        }

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = Strings.T("profiles_remove_title"),
            Content = profile.Name,
            PrimaryButtonText = Strings.T("profiles_remove"),
            CloseButtonText = Strings.T("btn_cancel"),
            DefaultButton = ContentDialogButton.Close,
        };

        if (await DialogGuard.ShowAsync(dialog) != ContentDialogResult.Primary) return;

        try
        {
            await _client.CallAsync("profiles.remove", new { id = profile.Id });
            await LoadAsync();
        }
        catch (Exception ex)
        {
            ShowImport(false, ex.Message);
        }
    }

    // The service caps one ping call at 200 ids and one urltest call at 50 ids.
    private async void OnPing(object sender, RoutedEventArgs e) =>
        await RunLatencyTestAsync("profiles.ping", 200, "ping");

    private async void OnUrlTest(object sender, RoutedEventArgs e) =>
        await RunLatencyTestAsync("profiles.urltest", 50, "urltest");

    private async Task RunLatencyTestAsync(string method, int batchSize, string label)
    {
        if (_busy || _all.Count == 0) return;
        if (!_client.IsConnected)
        {
            ShowImport(false, Strings.T("service_not_running"));
            return;
        }

        _busy = true;
        PingButton.IsEnabled = false;
        UrlTestButton.IsEnabled = false;
        var started = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            foreach (var batch in _all.Chunk(batchSize))
            {
                var entries = await _client.CallAsync<List<PingEntry>>(method, new { ids = batch.Select(p => p.Id).ToArray() });
                foreach (var entry in entries)
                {
                    var profile = _all.FirstOrDefault(p => p.Id == entry.Id);
                    if (profile is null) continue;
                    profile.LatencyMs = entry.Ms;
                    profile.PingText = entry.Ms is { } ms ? $"{ms} ms" : entry.Error ?? Strings.T("profiles_ping_failed");
                }
            }

            ApplyFilterAndSort();
            Log.Info($"{label}: {_all.Count} server(s) in {started.ElapsedMilliseconds} ms");
        }
        catch (Exception ex)
        {
            Log.Error($"{label} failed after {started.ElapsedMilliseconds} ms", ex);
            ShowImport(false, ex.Message);
        }
        finally
        {
            _busy = false;
            ApplyFilterAndSort();
        }
    }

    private async void OnRefresh(object sender, RoutedEventArgs e) => await LoadAsync();

    private void ShowImport(bool success, string message)
    {
        _showingOfflineNotice = false;
        ImportBar.Severity = success ? InfoBarSeverity.Success : InfoBarSeverity.Warning;
        ImportBar.Message = message;
        ImportBar.IsOpen = true;
    }
}
