// SPDX-License-Identifier: MIT

using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;

namespace Xsecure.App;

/// <summary>Theme resource lookups, so pages stay correct in light and dark.</summary>
public static class Theme
{
    /// <summary>
    /// The theme the window shows (set by MainWindow, Light or Dark). Default means "follow the app theme".
    /// </summary>
    public static ElementTheme Current { get; set; } = ElementTheme.Default;

    public static Brush Brush(string key)
    {
        var app = Application.Current;
        var theme = Current switch
        {
            ElementTheme.Light => "Light",
            ElementTheme.Dark => "Dark",
            _ => app.RequestedTheme == ApplicationTheme.Dark ? "Dark" : "Light",
        };
        // Application.Resources resolves for the app theme, which can differ from the window toggle.
        return Find(app.Resources, theme, key) ?? (Brush)app.Resources[key];
    }

    private static Brush? Find(ResourceDictionary dict, string theme, string key)
    {
        if (dict.ThemeDictionaries.TryGetValue(theme, out var td)
            && td is ResourceDictionary themed
            && themed.TryGetValue(key, out var value)
            && value is Brush brush)
        {
            return brush;
        }

        foreach (var merged in dict.MergedDictionaries)
        {
            if (Find(merged, theme, key) is { } found) return found;
        }
        return null;
    }
}
