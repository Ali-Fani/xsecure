// SPDX-License-Identifier: MIT

using Microsoft.UI.Xaml;
using Xsecure.App.Ipc;

namespace Xsecure.App;

public sealed partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Title = "xsecure";
        Activated += async (_, _) => await RefreshAsync();
    }

    private bool _loaded;

    private async Task RefreshAsync()
    {
        if (_loaded) return;
        _loaded = true;
        StatusText.Text = (await PipeClient.QueryAsync()).Text;
    }

    private async void OnConnectTest(object sender, RoutedEventArgs e)
    {
        StatusText.Text = "...";
        StatusText.Text = (await PipeClient.QueryAsync()).Text;
    }
}
