// SPDX-License-Identifier: MIT

using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Xsecure.App;

/// <summary>
/// Shows a <see cref="ContentDialog"/> at most once at a time. WinUI throws a COMException when a
/// second dialog opens while one is showing (for example on a double click), which would crash the app.
/// </summary>
internal static class DialogGuard
{
    private static int _open;

    public static async Task<ContentDialogResult> ShowAsync(ContentDialog dialog)
    {
        if (Interlocked.Exchange(ref _open, 1) == 1)
        {
            return ContentDialogResult.None;
        }

        try
        {
            dialog.FlowDirection = Strings.IsRtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
            dialog.RequestedTheme = Theme.Current; // Default follows the app theme
            return await dialog.ShowAsync();
        }
        catch (Exception ex)
        {
            Log.Warn($"dialog failed ({ex.GetType().Name})", ex);
            return ContentDialogResult.None;
        }
        finally
        {
            Interlocked.Exchange(ref _open, 0);
        }
    }
}
