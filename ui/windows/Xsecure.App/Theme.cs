// SPDX-License-Identifier: MIT

using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;

namespace Xsecure.App;

/// <summary>Theme resource lookups, so pages stay correct in light and dark.</summary>
public static class Theme
{
    public static Brush Brush(string key) => (Brush)Application.Current.Resources[key];
}
