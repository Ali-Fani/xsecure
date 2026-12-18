// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Xsecure.App.Ipc;

namespace Xsecure.App.Pages;

public sealed partial class LogsPage : Page
{
    private const int MaxDisplay = 600;
    private readonly ServiceClient _client = ServiceClient.Instance;
    private readonly List<LogEntry> _all = [];
    private readonly ObservableCollection<LogEntry> _visible = [];
    private readonly ConcurrentQueue<LogEntry> _pendingQueue = new();
    private readonly DispatcherQueueTimer _flushTimer;
    private bool _ready;
    private bool _hooked;
    private ScrollViewer? _scroll;

    public LogsPage()
    {
        InitializeComponent();
        _ready = true;
        LogsList.ItemsSource = _visible;
        _flushTimer = DispatcherQueue.CreateTimer();
        _flushTimer.Interval = TimeSpan.FromMilliseconds(150);
        _flushTimer.Tick += (_, _) => FlushPendingLogs();

        Loaded += async (_, _) =>
        {
            ApplyLanguage();
            Hook();
            await LoadInitialAsync();
            _flushTimer.Start();
        };
        Unloaded += (_, _) =>
        {
            _flushTimer.Stop();
            Unhook();
        };
    }

    private void Hook()
    {
        if (_hooked) return;
        _hooked = true;
        _client.LogReceived += OnEntry;
        _client.ConnectionChanged += OnConnection;
        Log.EntryLogged += OnUiEntry;
        Strings.LanguageChanged += ApplyLanguage;
    }

    private void Unhook()
    {
        if (!_hooked) return;
        _hooked = false;
        _client.LogReceived -= OnEntry;
        _client.ConnectionChanged -= OnConnection;
        Log.EntryLogged -= OnUiEntry;
        Strings.LanguageChanged -= ApplyLanguage;
    }

    private void ApplyLanguage()
    {
        CopyButton.Content = Strings.T("btn_copy");
        ClearButton.Content = Strings.T("btn_clear");
        OpenFolderButton.Content = Strings.T("btn_open_logs");
        ReportBugButton.Content = Strings.T("bug_btn_open");
        LevelAllItem.Content = Strings.T("logs_level_all");
        LevelInfoItem.Content = Strings.T("logs_level_info");
        LevelWarnItem.Content = Strings.T("logs_level_warn");
        LevelErrorItem.Content = Strings.T("logs_level_error");
        SourceAllItem.Content = Strings.T("logs_src_all");
        SourceServiceItem.Content = Strings.T("logs_src_service");
        SourceEngineItem.Content = Strings.T("logs_src_engine");
        SourceUiItem.Content = Strings.T("logs_src_ui");
        SearchBox.PlaceholderText = Strings.T("logs_filter_placeholder");
    }

    private void OnConnection(bool connected)
    {
        if (connected) _ = LoadInitialAsync();
    }

    private async Task LoadInitialAsync()
    {
        var merged = new List<LogEntry>(Log.RecentEntries());
        if (_client.IsConnected)
        {
            try
            {
                var remote = await _client.CallAsync<List<LogEntry>>("logs.tail", new { limit = 300 });
                merged.AddRange(remote);
            }
            catch (Exception)
            {
                // Ignore transient errors while connecting.
            }
        }

        _all.Clear();
        _all.AddRange(merged.OrderBy(e => e.Ts, StringComparer.Ordinal).TakeLast(MaxDisplay));
        RebuildVisible();
    }

    private void OnUiEntry(LogEntry entry) => _pendingQueue.Enqueue(entry);

    private void OnEntry(LogEntry entry) => _pendingQueue.Enqueue(entry);

    private void FlushPendingLogs()
    {
        if (_pendingQueue.IsEmpty) return;

        var entries = new List<LogEntry>();
        while (_pendingQueue.TryDequeue(out var entry))
        {
            entries.Add(entry);
        }

        if (entries.Count == 0) return;

        // Follow the newest line only when the user is already at the bottom.
        var follow = IsAtBottom();

        foreach (var entry in entries)
        {
            if (_all.Count >= MaxDisplay) _all.RemoveAt(0);
            _all.Add(entry);
            if (Matches(entry))
            {
                if (_visible.Count >= MaxDisplay) _visible.RemoveAt(0);
                _visible.Add(entry);
            }
        }

        if (follow && _visible.Count > 0) LogsList.ScrollIntoView(_visible[^1]);
    }

    private bool IsAtBottom()
    {
        _scroll ??= FindScrollViewer(LogsList);
        // Before the list has a scroll viewer, treat it as at the bottom so the first lines show.
        return _scroll is null || _scroll.VerticalOffset >= _scroll.ScrollableHeight - 4;
    }

    private static ScrollViewer? FindScrollViewer(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is ScrollViewer sv) return sv;
            if (FindScrollViewer(child) is { } found) return found;
        }
        return null;
    }

    private static int SeverityRank(string level) => level.ToUpperInvariant() switch
    {
        "DEBUG" => 0,
        "INFO" => 1,
        "WARN" => 2,
        "ERROR" => 3,
        _ => 1,
    };

    private bool Matches(LogEntry entry)
    {
        var minRank = ((LevelBox.SelectedItem as ComboBoxItem)?.Tag as string) switch
        {
            "INFO" => 1,
            "WARN" => 2,
            "ERROR" => 3,
            _ => 0,
        };
        if (SeverityRank(entry.Level) < minRank) return false;

        var src = (SourceBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "all";
        if (src == "engine")
        {
            if (!entry.Source.Equals("engine", StringComparison.OrdinalIgnoreCase)
                && !entry.Source.Equals("sidecar", StringComparison.OrdinalIgnoreCase)
                && !entry.Source.Equals("openvpn", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        else if (src != "all" && !entry.Source.Equals(src, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var q = SearchBox.Text.Trim();
        return q.Length == 0 || entry.Formatted.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void RebuildVisible()
    {
        if (!_ready) return;
        _visible.Clear();
        foreach (var entry in _all.Where(Matches))
        {
            _visible.Add(entry);
        }
    }

    private void OnFilterChanged(object sender, object e)
    {
        if (!_ready) return;
        RebuildVisible();
    }

    private void OnCopy(object sender, RoutedEventArgs e)
    {
        var text = string.Join("\n", _visible.Select(x => x.Formatted));
        var pkg = new DataPackage();
        pkg.SetText(text);
        Clipboard.SetContent(pkg);
    }

    private void OnClear(object sender, RoutedEventArgs e)
    {
        _all.Clear();
        _visible.Clear();
    }

    private void OnOpenFolder(object sender, RoutedEventArgs e)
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
        }
    }

    private async void OnReportBug(object sender, RoutedEventArgs e)
    {
        if (XamlRoot is not null)
        {
            await BugReportDialog.ShowAsync(XamlRoot);
        }
    }
}
