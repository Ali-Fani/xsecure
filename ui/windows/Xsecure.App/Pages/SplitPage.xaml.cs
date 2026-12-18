// SPDX-License-Identifier: MIT

using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Win32;
using Windows.Storage.Pickers;
using WinRT.Interop;
using Xsecure.App.Ipc;

namespace Xsecure.App.Pages;

public sealed partial class SplitPage : Page
{
    private readonly ServiceClient _client = ServiceClient.Instance;
    private RoutingSet _set = new();
    private readonly HashSet<string> _persistedIds = [];
    private bool _ready;
    private bool _hooked;
    private bool _loading = true;
    private bool _busy;
    private bool _dirty;
    private bool _populating;
    private bool _showingOfflineNotice;

    public SplitPage()
    {
        InitializeComponent();
        _ready = true;
        ApplyLanguage();
        Loaded += async (_, _) =>
        {
            ApplyLanguage();
            if (!_hooked)
            {
                _hooked = true;
                Strings.LanguageChanged += ApplyLanguage;
                _client.ConnectionChanged += OnConnection;
                _client.RoutingChanged += OnRoutingChanged;
            }
            await LoadAsync();
        };
        Unloaded += (_, _) =>
        {
            if (!_hooked) return;
            _hooked = false;
            Strings.LanguageChanged -= ApplyLanguage;
            _client.ConnectionChanged -= OnConnection;
            _client.RoutingChanged -= OnRoutingChanged;
        };
    }

    private void OnConnection(bool connected) => ReloadIfClean();

    private void OnRoutingChanged() => ReloadIfClean();

    // A routing event (e.g. a tray switch) must not wipe edits the user has not saved yet.
    private void ReloadIfClean()
    {
        if (!_busy && !_dirty) _ = LoadAsync();
    }

    private void OnTextEdited(object sender, TextChangedEventArgs e) => MarkDirty();

    private void OnModeEdited(object sender, SelectionChangedEventArgs e) => MarkDirty();

    private void MarkDirty()
    {
        if (_ready && !_populating) _dirty = true;
    }

    private void ApplyLanguage()
    {
        ProfilesTitle.Text = Strings.T("split_profiles");
        AutomationProperties.SetName(RoutingList, Strings.T("split_profiles"));
        NewButton.Content = Strings.T("btn_new");
        DeleteButton.Content = Strings.T("btn_delete");
        PresetsButton.Content = Strings.T("btn_presets");
        PresetBypassLanItem.Text = Strings.T("split_preset_bypass_lan");
        PresetIranItem.Text = Strings.T("split_preset_iran");
        PresetBrowsersItem.Text = Strings.T("split_preset_browsers");
        PickAppButton.Content = Strings.T("btn_pick_app");
        BrowseExeButton.Content = Strings.T("btn_browse_exe");
        SaveButton.Content = Strings.T("btn_save");
        ActivateButton.Content = Strings.T("btn_save_activate");
        ReloadButton.Content = Strings.T("btn_reload");

        ModeBox.Header = Strings.T("split_mode_label");
        AutomationProperties.SetName(ModeBox, Strings.T("split_aut_mode"));
        ModeOffItem.Content = Strings.T("split_mode_off");
        ModeIncludeItem.Content = Strings.T("split_mode_include");
        ModeExcludeItem.Content = Strings.T("split_mode_exclude");

        NameBox.Header = Strings.T("split_name_label");
        AppsLabel.Text = Strings.T("split_apps_label");
        AppsHint.Text = Strings.T("split_apps_hint");
        AutomationProperties.SetName(AppsBox, Strings.T("split_aut_apps"));
        IpsBox.Header = Strings.T("split_ips_label");
        AutomationProperties.SetName(IpsBox, Strings.T("split_aut_ips"));
        DomainsBox.Header = Strings.T("split_domains_label");
        DomainsHint.Text = Strings.T("split_domains_hint");
        AutomationProperties.SetName(DomainsBox, Strings.T("split_aut_domains"));
        GeoIpBox.Header = Strings.T("split_geoip_label");
        AutomationProperties.SetName(GeoIpBox, Strings.T("split_aut_geoip"));
        GeoSiteBox.Header = Strings.T("split_geosite_label");
        AutomationProperties.SetName(GeoSiteBox, Strings.T("split_aut_geosite"));
    }

    private async Task LoadAsync()
    {
        _loading = true;
        try
        {
            if (!_client.IsConnected)
            {
                _set = new RoutingSet();
                _persistedIds.Clear();
                RoutingList.ItemsSource = null;
                NewButton.IsEnabled = false;
                StatusBar.Severity = InfoBarSeverity.Informational;
                StatusBar.Message = Strings.T("service_not_running");
                StatusBar.IsOpen = true;
                _showingOfflineNotice = true;
                return;
            }

            NewButton.IsEnabled = true;
            if (_showingOfflineNotice)
            {
                StatusBar.IsOpen = false;
                _showingOfflineNotice = false;
            }

            _set = await _client.CallAsync<RoutingSet>("routing.list");
            _persistedIds.Clear();
            foreach (var r in _set.Routing) _persistedIds.Add(r.Id);

            RoutingList.ItemsSource = null;
            RoutingList.ItemsSource = _set.Routing;
            RoutingList.SelectedItem = _set.Routing.FirstOrDefault(r => r.Id == _set.Active) ?? _set.Routing.FirstOrDefault();
        }
        catch (Exception ex)
        {
            Status(false, Strings.T("split_err_load") + ex.Message);
        }
        finally
        {
            _loading = false;
            ShowEditor(RoutingList.SelectedItem as RoutingProfile);
        }
    }

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_ready || _loading) return;
        ShowEditor(RoutingList.SelectedItem as RoutingProfile);
    }

    private void ShowEditor(RoutingProfile? profile)
    {
        _populating = true;
        try
        {
            DeleteButton.IsEnabled = profile is not null;
            Editor.IsEnabled = profile is not null;
            if (profile is null)
            {
                NameBox.Text = "";
                AppsBox.Text = IpsBox.Text = DomainsBox.Text = GeoIpBox.Text = GeoSiteBox.Text = "";
                return;
            }

            NameBox.Text = profile.Name;
            ModeBox.SelectedIndex = profile.Split.Mode switch
            {
                SplitMode.Include => 1,
                SplitMode.Exclude => 2,
                _ => 0,
            };
            AppsBox.Text = string.Join("\n", profile.Split.Apps.Select(a => a.ToString()));
            IpsBox.Text = string.Join("\n", profile.Split.Ips);
            DomainsBox.Text = string.Join("\n", profile.Split.Domains.Select(d => d.ToString()));
            GeoIpBox.Text = string.Join("\n", profile.Split.Geoip);
            GeoSiteBox.Text = string.Join("\n", profile.Split.Geosite);
        }
        finally
        {
            _populating = false;
            _dirty = false;
        }
    }

    private void OnNew(object sender, RoutedEventArgs e)
    {
        var profile = new RoutingProfile
        {
            Id = "r" + Guid.NewGuid().ToString("N")[..12],
            Name = Strings.T("split_new_name"),
        };
        _set.Routing.Add(profile);
        RoutingList.ItemsSource = null;
        RoutingList.ItemsSource = _set.Routing;
        RoutingList.SelectedItem = profile;
        ShowEditor(profile);
        _dirty = true; // an unsaved new profile counts as an edit
    }

    private async void OnDelete(object sender, RoutedEventArgs e)
    {
        if (RoutingList.SelectedItem is not RoutingProfile profile) return;
        if (!_client.IsConnected)
        {
            Status(false, Strings.T("service_not_running"));
            return;
        }

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = Strings.T("split_delete_title"),
            Content = profile.Name,
            PrimaryButtonText = Strings.T("btn_delete"),
            CloseButtonText = Strings.T("btn_cancel"),
            DefaultButton = ContentDialogButton.Close,
        };

        if (await DialogGuard.ShowAsync(dialog) != ContentDialogResult.Primary) return;

        try
        {
            if (_persistedIds.Contains(profile.Id))
            {
                await _client.CallAsync("routing.remove", new { id = profile.Id });
                _persistedIds.Remove(profile.Id);
            }
            await LoadAsync();
        }
        catch (Exception ex)
        {
            Status(false, ex.Message);
        }
    }

    private void ClearRuleBoxes()
    {
        AppsBox.Text = "";
        IpsBox.Text = "";
        DomainsBox.Text = "";
        GeoIpBox.Text = "";
        GeoSiteBox.Text = "";
    }

    private void OnPresetBypassLan(object sender, RoutedEventArgs e)
    {
        if (RoutingList.SelectedItem is null) OnNew(sender, e);
        ClearRuleBoxes();
        NameBox.Text = Strings.T("split_preset_bypass_lan");
        ModeBox.SelectedIndex = 2; // Exclude
        IpsBox.Text = "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n169.254.0.0/16\nfc00::/7\nfe80::/10";
        DomainsBox.Text = "suffix:local\nsuffix:lan";
        GeoIpBox.Text = "private";
    }

    private void OnPresetIranDirect(object sender, RoutedEventArgs e)
    {
        if (RoutingList.SelectedItem is null) OnNew(sender, e);
        ClearRuleBoxes();
        NameBox.Text = Strings.T("split_preset_iran");
        ModeBox.SelectedIndex = 2; // Exclude
        DomainsBox.Text = "suffix:ir";
        GeoIpBox.Text = "ir\nprivate";
        GeoSiteBox.Text = "ir\ncategory-ir";
    }

    private void OnPresetOnlyBrowsers(object sender, RoutedEventArgs e)
    {
        if (RoutingList.SelectedItem is null) OnNew(sender, e);
        ClearRuleBoxes();
        NameBox.Text = Strings.T("split_preset_browsers");
        ModeBox.SelectedIndex = 1; // Include
        AppsBox.Text = "chrome.exe\nmsedge.exe\nfirefox.exe\nbrave.exe\nopera.exe";
    }

    private async void OnBrowseExe(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker();
            InitializeWithWindow.Initialize(picker, MainWindow.MainHwnd);
            picker.FileTypeFilter.Add(".exe");
            var file = await picker.PickSingleFileAsync();
            if (file is null) return;
            AppendAppLine("path:" + file.Path);
        }
        catch (Exception ex)
        {
            Status(false, ex.Message);
        }
    }

    private sealed class AppCandidate
    {
        public string Label { get; init; } = "";
        public string ExePath { get; init; } = "";
    }

    private async void OnPickApp(object sender, RoutedEventArgs e)
    {
        // Scanning processes and the registry takes a while: disable the button until it finishes.
        PickAppButton.IsEnabled = false;
        PickAppButton.Content = Strings.T("split_pick_scanning");
        List<AppCandidate> candidates;
        try
        {
            candidates = await Task.Run(DiscoverApps);
        }
        catch (Exception ex)
        {
            Status(false, ex.Message);
            return;
        }
        finally
        {
            PickAppButton.IsEnabled = true;
            PickAppButton.Content = Strings.T("btn_pick_app");
        }

        var searchBox = new TextBox { PlaceholderText = Strings.T("split_pick_search") };
        var listView = new ListView
        {
            SelectionMode = ListViewSelectionMode.Multiple,
            MaxHeight = 320,
            DisplayMemberPath = "Label",
        };
        listView.ItemsSource = candidates;
        searchBox.TextChanged += (_, _) =>
        {
            var q = searchBox.Text.Trim();
            listView.ItemsSource = q.Length == 0
                ? candidates
                : candidates.Where(c => c.Label.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
        };

        var panel = new StackPanel { Spacing = 8, Width = 460 };
        panel.Children.Add(searchBox);
        panel.Children.Add(listView);

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = Strings.T("split_pick_title"),
            Content = panel,
            PrimaryButtonText = Strings.T("split_pick_add"),
            CloseButtonText = Strings.T("btn_cancel"),
            DefaultButton = ContentDialogButton.Primary,
        };

        if (await DialogGuard.ShowAsync(dialog) != ContentDialogResult.Primary) return;
        foreach (var item in listView.SelectedItems.OfType<AppCandidate>())
        {
            AppendAppLine("path:" + item.ExePath);
        }
    }

    private static List<AppCandidate> DiscoverApps()
    {
        var seen = new Dictionary<string, AppCandidate>(StringComparer.OrdinalIgnoreCase);
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                var path = proc.MainModule?.FileName;
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
                seen.TryAdd(path, new AppCandidate
                {
                    Label = $"{Path.GetFileNameWithoutExtension(path)} — {path}",
                    ExePath = path,
                });
            }
            catch (Exception)
            {
                // System / protected processes cannot expose MainModule.
            }
            finally
            {
                proc.Dispose();
            }
        }

        string[] uninstallRoots =
        [
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ];
        foreach (var root in new[] { Registry.LocalMachine, Registry.CurrentUser })
        {
            foreach (var sub in uninstallRoots)
            {
                try
                {
                    using var rk = root.OpenSubKey(sub);
                    if (rk is null) continue;
                    foreach (var name in rk.GetSubKeyNames())
                    {
                        using var app = rk.OpenSubKey(name);
                        var icon = (app?.GetValue("DisplayIcon") as string)?.Trim('"');
                        if (!string.IsNullOrEmpty(icon))
                        {
                            var comma = icon.IndexOf(',');
                            if (comma > 0) icon = icon[..comma].Trim('"');
                            if (icon.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(icon))
                            {
                                var title = app?.GetValue("DisplayName") as string ?? Path.GetFileNameWithoutExtension(icon);
                                seen.TryAdd(icon, new AppCandidate { Label = $"{title} — {icon}", ExePath = icon });
                            }
                        }
                    }
                }
                catch (Exception)
                {
                    // Ignore inaccessible registry hives.
                }
            }
        }

        return seen.Values.OrderBy(c => c.Label, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private void AppendAppLine(string line)
    {
        var existing = Lines(AppsBox.Text);
        if (!existing.Contains(line, StringComparer.OrdinalIgnoreCase))
        {
            existing.Add(line);
            AppsBox.Text = string.Join("\n", existing);
        }
    }

    private async void OnSave(object sender, RoutedEventArgs e) => await SaveAsync(activate: false);

    private async void OnActivate(object sender, RoutedEventArgs e) => await SaveAsync(activate: true);

    private async void OnReload(object sender, RoutedEventArgs e) => await LoadAsync();

    private async Task SaveAsync(bool activate)
    {
        if (_busy || RoutingList.SelectedItem is not RoutingProfile current) return;
        if (!_client.IsConnected)
        {
            Status(false, Strings.T("service_not_running"));
            return;
        }

        var name = NameBox.Text.Trim();
        if (name.Length == 0)
        {
            Status(false, Strings.T("split_err_name"));
            return;
        }

        // Build a new profile and leave the page's model alone until the service accepts it.
        var profile = new RoutingProfile
        {
            Id = current.Id,
            Name = name,
            Split = new SplitTunnel
            {
                Mode = (ModeBox.SelectedItem as ComboBoxItem)?.Tag switch
                {
                    "Include" => SplitMode.Include,
                    "Exclude" => SplitMode.Exclude,
                    _ => SplitMode.Off,
                },
                Apps = ParseApps(AppsBox.Text),
                Ips = Lines(IpsBox.Text),
                Domains = ParseDomains(DomainsBox.Text),
                Geoip = Lines(GeoIpBox.Text),
                Geosite = Lines(GeoSiteBox.Text),
            },
        };

        _busy = true;
        try
        {
            var res = await _client.CallAsync<ApplyResult>("routing.upsert", profile);
            var index = _set.Routing.IndexOf(current);
            if (index >= 0) _set.Routing[index] = profile;
            _persistedIds.Add(profile.Id);
            RefreshList(profile);
            if (activate)
            {
                res = await _client.CallAsync<ApplyResult>("routing.activate", new { id = profile.Id });
                _set.Active = profile.Id;
            }

            Log.Info(
                $"routing saved: {profile.Id} mode {profile.Split.Mode} apps {profile.Split.Apps.Count} " +
                $"ips {profile.Split.Ips.Count} domains {profile.Split.Domains.Count} active {_set.Active}");
            Status(true, res.Describe(activate ? Strings.T("split_saved_activated") : Strings.T("split_saved")));
        }
        catch (Exception ex)
        {
            Log.Error("saving routing profiles failed", ex);
            Status(false, ex.Message);
        }
        finally
        {
            _busy = false;
        }
    }

    private void RefreshList(RoutingProfile selected)
    {
        RoutingList.ItemsSource = null;
        RoutingList.ItemsSource = _set.Routing;
        RoutingList.SelectedItem = selected;
    }

    private static List<string> Lines(string text) =>
        text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    private static List<AppMatch> ParseApps(string text)
    {
        var apps = new List<AppMatch>();
        foreach (var line in Lines(text))
        {
            if (line.StartsWith("path:", StringComparison.OrdinalIgnoreCase))
                apps.Add(new AppMatch { Path = line[5..].Trim() });
            else if (line.StartsWith("name:", StringComparison.OrdinalIgnoreCase))
                apps.Add(new AppMatch { Name = line[5..].Trim() });
            else if (IsFullPath(line))
                apps.Add(new AppMatch { Path = line });
            else
                apps.Add(new AppMatch { Name = line });
        }

        return apps;
    }

    // A bare full path (C:\...\app.exe or \\server\share\app.exe) is an exact-file match, not a process name.
    private static bool IsFullPath(string line) =>
        Path.IsPathRooted(line) && line.IndexOfAny(['\\', '/', ':']) >= 0;

    private static List<DomainMatch> ParseDomains(string text)
    {
        var domains = new List<DomainMatch>();
        foreach (var line in Lines(text))
        {
            if (line.StartsWith("exact:", StringComparison.OrdinalIgnoreCase))
                domains.Add(new DomainMatch { Exact = line[6..].Trim() });
            else if (line.StartsWith("suffix:", StringComparison.OrdinalIgnoreCase))
                domains.Add(new DomainMatch { Suffix = line[7..].Trim() });
            else if (line.StartsWith("keyword:", StringComparison.OrdinalIgnoreCase))
                domains.Add(new DomainMatch { Keyword = line[8..].Trim() });
            else if (line.StartsWith("regex:", StringComparison.OrdinalIgnoreCase))
                domains.Add(new DomainMatch { Regex = line[6..].Trim() });
            else
                domains.Add(new DomainMatch { Exact = line });
        }

        return domains;
    }

    private void Status(bool success, string message)
    {
        _showingOfflineNotice = false;
        StatusBar.Severity = success ? InfoBarSeverity.Success : InfoBarSeverity.Error;
        StatusBar.Message = message;
        StatusBar.IsOpen = true;
    }
}
