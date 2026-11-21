// SPDX-License-Identifier: MIT

using System.Collections.ObjectModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;
using Xsecure.App.Ipc;

namespace Xsecure.App.Pages;

public sealed partial class LogsPage : Page
{
    private const int MaxDisplay = 600;
    private readonly ServiceClient _client = ServiceClient.Instance;
    private readonly List<LogEntry> _all = [];
    private readonly ObservableCollection<LogEntry> _visible = [];
    private bool _ready;
    private bool _hooked;

    public LogsPage()
    {
        InitializeComponent();
        _ready = true;
        LogsList.ItemsSource = _visible;
        Loaded += async (_, _) =>
        {
            ApplyLanguage();
            Hook();
            await LoadInitialAsync();
        };
        Unloaded += (_, _) => Unhook();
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

    private void OnUiEntry(LogEntry entry) => DispatcherQueue.TryEnqueue(() => AppendEntry(entry));

    private void OnEntry(LogEntry entry) => AppendEntry(entry);

    private void AppendEntry(LogEntry entry)
    {
        if (_all.Count >= MaxDisplay) _all.RemoveAt(0);
        _all.Add(entry);
        if (Matches(entry))
        {
            if (_visible.Count >= MaxDisplay) _visible.RemoveAt(0);
            _visible.Add(entry);
        }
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
        if (src != "all" && !entry.Source.Equals(src, StringComparison.OrdinalIgnoreCase)) return false;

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
}
