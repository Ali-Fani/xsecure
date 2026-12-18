// SPDX-License-Identifier: MIT

using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Xsecure.App.Ipc;

namespace Xsecure.App.Pages;

public sealed partial class SubscriptionsPage : Page
{
    private readonly ServiceClient _client = ServiceClient.Instance;
    private bool _hooked;
    private bool _busy;
    private bool _showingOfflineNotice;
    private int _count;

    public SubscriptionsPage()
    {
        InitializeComponent();
        ApplyLanguage();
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
        AddTitle.Text = Strings.T("subs_add_title");
        AddDesc.Text = Strings.T("subs_add_desc");
        NameBox.Header = Strings.T("subs_name_label");
        UrlBox.Header = Strings.T("subs_url_label");
        UserAgentBox.Header = Strings.T("subs_ua_label");
        AutomationProperties.SetName(NameBox, Strings.T("subs_aut_name"));
        AutomationProperties.SetName(UrlBox, Strings.T("subs_aut_url"));
        AutomationProperties.SetName(UserAgentBox, Strings.T("subs_aut_ua"));
        AddButton.Content = Strings.T("btn_add");
        RefreshAllButton.Content = Strings.T("btn_refresh_all");
        EmptyText.Text = Strings.T("subs_empty");
        ShowCount();

        // Re-creating the rows runs OnRowButtonLoaded again, which picks up the new language.
        var rows = SubList.ItemsSource;
        SubList.ItemsSource = null;
        SubList.ItemsSource = rows;
    }

    private void ShowCount() => CountText.Text = $"{Strings.T("nav_subscriptions")} ({_count})";

    private void OnRowButtonLoaded(object sender, RoutedEventArgs e)
    {
        if (sender is Button button)
        {
            button.Content = Strings.T((button.Tag as string) == "remove" ? "btn_remove" : "btn_refresh");
        }
    }

    private async Task LoadAsync()
    {
        if (!_client.IsConnected)
        {
            SubList.ItemsSource = null;
            _count = 0;
            ShowCount();
            EmptyText.Visibility = Visibility.Visible;
            RefreshAllButton.IsEnabled = false;
            StatusBar.Severity = InfoBarSeverity.Informational;
            StatusBar.Message = Strings.T("service_not_running");
            StatusBar.IsOpen = true;
            _showingOfflineNotice = true;
            return;
        }

        if (_showingOfflineNotice)
        {
            StatusBar.IsOpen = false;
            _showingOfflineNotice = false;
        }

        try
        {
            var subs = await _client.CallAsync<List<SubscriptionSummary>>("subscriptions.list");
            SubList.ItemsSource = subs;
            _count = subs.Count;
            ShowCount();
            EmptyText.Visibility = subs.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            RefreshAllButton.IsEnabled = subs.Count > 0;
        }
        catch (Exception ex)
        {
            Status(false, Strings.T("subs_err_load") + ex.Message);
        }
    }

    private async void OnAdd(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (!_client.IsConnected)
        {
            Status(false, Strings.T("service_not_running"));
            return;
        }
        var name = NameBox.Text.Trim();
        var url = UrlBox.Text.Trim();
        var ua = UserAgentBox.Text.Trim();
        if (name.Length == 0 || url.Length == 0)
        {
            Status(false, Strings.T("subs_err_fields"));
            return;
        }

        _busy = true;
        AddButton.IsEnabled = false;
        try
        {
            // The URL is a credential: log the name only.
            Log.Info($"adding subscription {name}");
            var added = await _client.CallAsync<IdParams>(
                "subscriptions.add",
                new { name, url, user_agent = ua.Length == 0 ? null : ua });
            NameBox.Text = "";
            UrlBox.Text = "";
            UserAgentBox.Text = "";
            await LoadAsync();

            try
            {
                var items = await _client.CallAsync<List<RefreshItem>>("subscriptions.refresh", new { id = added.Id });
                var item = items.FirstOrDefault();
                await LoadAsync();
                Status(item?.Error is null, item?.Error is null
                    ? string.Format(Strings.T("subs_added_fetched"), item?.Profiles ?? 0)
                    : Strings.T("subs_added_failed") + item.Error);
            }
            catch (Exception ex)
            {
                Status(false, Strings.T("subs_added_refresh_failed") + ex.Message);
            }
        }
        catch (Exception ex)
        {
            Log.Error("adding a subscription failed", ex);
            Status(false, ex.Message);
        }
        finally
        {
            _busy = false;
            AddButton.IsEnabled = true;
        }
    }

    private async void OnRefreshAll(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if (!_client.IsConnected)
        {
            Status(false, Strings.T("service_not_running"));
            return;
        }
        _busy = true;
        RefreshAllButton.IsEnabled = false;
        try
        {
            var items = await _client.CallAsync<List<RefreshItem>>("subscriptions.refresh", new { });
            var failed = items.Where(i => i.Error is not null).ToList();
            Log.Info($"refresh all: {items.Count - failed.Count} ok, {failed.Count} failed");
            await LoadAsync();
            Status(failed.Count == 0, failed.Count == 0
                ? string.Format(Strings.T("subs_refreshed"), items.Count)
                : string.Format(Strings.T("subs_some_failed"), failed.Count, items.Count)
                    + string.Join("; ", failed.Select(f => f.Error)));
        }
        catch (Exception ex)
        {
            Status(false, ex.Message);
        }
        finally
        {
            _busy = false;
            RefreshAllButton.IsEnabled = _client.IsConnected && _count > 0;
        }
    }

    private async void OnRefreshOne(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        if ((sender as FrameworkElement)?.DataContext is not SubscriptionSummary sub) return;
        if (!_client.IsConnected)
        {
            Status(false, Strings.T("service_not_running"));
            return;
        }

        _busy = true;
        try
        {
            var items = await _client.CallAsync<List<RefreshItem>>("subscriptions.refresh", new { id = sub.Id });
            var item = items.FirstOrDefault();
            await LoadAsync();
            Status(item?.Error is null, item?.Error ?? string.Format(Strings.T("subs_fetched"), item?.Profiles ?? 0));
        }
        catch (Exception ex)
        {
            Status(false, ex.Message);
        }
        finally
        {
            _busy = false;
        }
    }

    private async void OnRemove(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not SubscriptionSummary sub) return;
        if (!_client.IsConnected)
        {
            Status(false, Strings.T("service_not_running"));
            return;
        }

        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = Strings.T("subs_remove_title"),
            Content = string.Format(Strings.T("subs_remove_content"), sub.Name, sub.ProfileCount),
            PrimaryButtonText = Strings.T("btn_remove"),
            CloseButtonText = Strings.T("btn_cancel"),
            DefaultButton = ContentDialogButton.Close,
        };

        if (await DialogGuard.ShowAsync(dialog) != ContentDialogResult.Primary) return;

        try
        {
            await _client.CallAsync("subscriptions.remove", new { id = sub.Id });
            await LoadAsync();
        }
        catch (Exception ex)
        {
            Status(false, ex.Message);
        }
    }

    private void Status(bool success, string message)
    {
        _showingOfflineNotice = false;
        StatusBar.Severity = success ? InfoBarSeverity.Success : InfoBarSeverity.Error;
        StatusBar.Message = message;
        StatusBar.IsOpen = true;
    }
}
