// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text.Json;

namespace Xsecure.App;

/// <summary>UI-only preferences persisted in %LOCALAPPDATA%\xsecure\ui-settings.json.</summary>
public sealed class UiSettings
{
    public const string DefaultProxyBypass =
        "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    private static readonly string SettingsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "xsecure",
        "ui-settings.json");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
    };

    public static UiSettings Current { get; } = Load();

    public string Language { get; set; } = DefaultLanguage();
    public bool MinimizeToTray { get; set; } = true;
    public bool NotificationsEnabled { get; set; } = true;
    public bool AutoSetSystemProxy { get; set; } = true;
    public string SystemProxyBypass { get; set; } = DefaultProxyBypass;

    /// <summary>"system", "light" or "dark".</summary>
    public string Theme { get; set; } = "system";

    /// <summary>Opt-in automatic crash and error log reporting to Sentry (scrubbed before send).</summary>
    public bool SentryEnabled { get; set; } = false;

    public static void Save()
    {
        try
        {
            var dir = Path.GetDirectoryName(SettingsPath);
            if (dir is not null) Directory.CreateDirectory(dir);
            File.WriteAllText(SettingsPath, JsonSerializer.Serialize(Current, JsonOptions));
        }
        catch (Exception ex)
        {
            Log.Warn("could not save UI settings", ex);
        }
    }

    private static string DefaultLanguage() =>
        CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "fa" ? "fa" : "en";

    private static UiSettings Load()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                var loaded = JsonSerializer.Deserialize<UiSettings>(File.ReadAllText(SettingsPath), JsonOptions);
                if (loaded is not null)
                {
                    loaded.Language = loaded.Language == "fa" ? "fa" : "en";
                    if (string.IsNullOrWhiteSpace(loaded.SystemProxyBypass))
                        loaded.SystemProxyBypass = DefaultProxyBypass;
                    var theme = (loaded.Theme ?? "").Trim().ToLowerInvariant();
                    loaded.Theme = theme is "light" or "dark" ? theme : "system";
                    return loaded;
                }
            }
        }
        catch (Exception ex)
        {
            Log.Warn("could not load UI settings; using defaults", ex);
        }

        return new UiSettings();
    }
}
