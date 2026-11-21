// SPDX-License-Identifier: MIT

using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Xsecure.App.Ipc;

namespace Xsecure.App.Pages;

public sealed partial class SubscriptionsPage : Page
{
    private readonly ServiceClient _client = ServiceClient.Instance;
    private bool _hooked;
    private bool _busy;
    private bool _showingOfflineNotice;

    public SubscriptionsPage()
    {
        InitializeComponent();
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
        AddButton.Content = Strings.T("btn_add");
        RefreshAllButton.Content = Strings.T("btn_refresh_all");
    }

    private async Task LoadAsync()
    {
        if (!_client.IsConnected)
        {
            SubList.ItemsSource = null;
            CountText.Text = $"{Strings.T("nav_subscriptions")} (0)";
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
            CountText.Text = $"{Strings.T("nav_subscriptions")} ({subs.Count})";
            EmptyText.Visibility = subs.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            RefreshAllButton.IsEnabled = subs.Count > 0;
        }
        catch (Exception ex)
        {
            Status(false, "Could not load subscriptions: " + ex.Message);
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
            Status(false, "A subscription needs a name and an https URL.");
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
                    ? $"Added and fetched {item?.Profiles ?? 0} profile(s)."
                    : "Added, but the first fetch failed: " + item.Error);
            }
            catch (Exception ex)
            {
                Status(false, "Added, but refresh failed: " + ex.Message);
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
                ? $"Refreshed {items.Count} subscription(s)."
                : $"{failed.Count} of {items.Count} failed: " + string.Join("; ", failed.Select(f => f.Error)));
        }
        catch (Exception ex)
        {
            Status(false, ex.Message);
        }
        finally
        {
            _busy = false;
            RefreshAllButton.IsEnabled = true;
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
            Status(item?.Error is null, item?.Error ?? $"Fetched {item?.Profiles ?? 0} profile(s).");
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
            Title = "Remove subscription?",
            Content = $"{sub.Name} and its {sub.ProfileCount} profile(s)",
            PrimaryButtonText = "Remove",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };

        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;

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
