// SPDX-License-Identifier: MIT

using Microsoft.UI;
using Microsoft.UI.Xaml;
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
        ClearButton.Content = Strings.T("btn_clear");
        PingButton.Content = Strings.T("btn_test_all");
        RefreshButton.Content = Strings.T("btn_refresh");
    }

    private async Task LoadAsync()
    {
        if (!_client.IsConnected)
        {
            _all = [];
            _populatingFilters = true;
            try
            {
                GroupBox.ItemsSource = new List<string> { "All groups" };
                GroupBox.SelectedIndex = 0;
            }
            finally
            {
                _populatingFilters = false;
            }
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
            _populatingFilters = true;
            try
            {
                var prevGroup = GroupBox.SelectedItem as string ?? "All groups";
                var groups = new List<string> { "All groups" };
                groups.AddRange(_all.Select(p => p.Group).Where(g => !string.IsNullOrEmpty(g)).Distinct()!.Cast<string>().OrderBy(g => g));
                GroupBox.ItemsSource = groups;
                GroupBox.SelectedItem = groups.Contains(prevGroup) ? prevGroup : "All groups";
            }
            finally
            {
                _populatingFilters = false;
            }
            ApplyFilterAndSort();
        }
        catch (Exception ex)
        {
            ShowImport(false, "Could not load servers: " + ex.Message);
        }
    }

    private void ApplyFilterAndSort()
    {
        if (!_ready) return;

        var query = SearchBox.Text.Trim();
        var group = GroupBox.SelectedItem as string;
        var filtered = _all.Where(p =>
            (string.IsNullOrEmpty(group) || group == "All groups" || p.Group == group) &&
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
            if (result.Added.Count > 0) parts.Add($"Added {result.Added.Count} profile(s).");
            if (result.Duplicates > 0) parts.Add($"Skipped {result.Duplicates} duplicate(s).");
            if (result.Errors.Count > 0) parts.Add($"{result.Errors.Count} rejected: " + string.Join("; ", result.Errors.Take(4)));

            ShowImport(result.Errors.Count == 0 && (result.Added.Count > 0 || result.Duplicates > 0),
                parts.Count == 0 ? "Nothing imported." : string.Join(" ", parts));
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
            ImportButton.IsEnabled = true;
        }
    }

    private async void OnPasteClipboard(object sender, RoutedEventArgs e)
    {
        try
        {
            var pkg = Clipboard.GetContent();
            if (!pkg.Contains(StandardDataFormats.Text))
            {
                ShowImport(false, "Clipboard has no text.");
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
            Clipboard.SetContent(pkg);
            ShowImport(true, $"Copied share link for {profile.Name}.");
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
                CloseButtonText = "Close",
            };
            await dialog.ShowAsync();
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
            Title = "Remove server?",
            Content = profile.Name,
            PrimaryButtonText = "Remove",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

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
                    profile.PingText = entry.Ms is { } ms ? $"{ms} ms" : entry.Error ?? "failed";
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
