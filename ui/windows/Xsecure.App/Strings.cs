// SPDX-License-Identifier: MIT

namespace Xsecure.App;

/// <summary>Bilingual string table (English + Persian RTL), backed by <see cref="UiSettings"/>.</summary>
public static class Strings
{
    private static readonly Dictionary<string, string> En = new()
    {
        ["app_title"] = "xsecure",
        ["nav_home"] = "Home",
        ["nav_servers"] = "Servers",
        ["nav_split"] = "Split tunneling",
        ["nav_subscriptions"] = "Subscriptions",
        ["nav_logs"] = "Logs",
        ["nav_settings"] = "Settings",

        ["service_not_running"] = "Service not running",
        ["connecting_pipe"] = "Connecting…",
        ["state_stopped"] = "Disconnected",
        ["state_starting"] = "Connecting…",
        ["state_running"] = "Connected",
        ["state_reconnecting"] = "Reconnecting…",
        ["state_failed"] = "Failed",

        ["btn_connect"] = "Connect",
        ["btn_disconnect"] = "Disconnect",
        ["btn_cancel"] = "Cancel",
        ["btn_import"] = "Import",
        ["btn_paste"] = "Paste clipboard",
        ["btn_import_file"] = "Import .conf…",
        ["btn_clear"] = "Clear",
        ["btn_test_all"] = "Test all",
        ["btn_refresh"] = "Refresh",
        ["btn_copy_link"] = "Copy link",
        ["btn_remove"] = "Remove",
        ["btn_save"] = "Save",
        ["btn_save_activate"] = "Save and activate",
        ["btn_reload"] = "Reload",
        ["btn_new"] = "New",
        ["btn_delete"] = "Delete",
        ["btn_pick_app"] = "Pick app…",
        ["btn_browse_exe"] = "Browse .exe…",
        ["btn_presets"] = "Add preset",
        ["btn_add"] = "Add",
        ["btn_refresh_all"] = "Refresh all",
        ["btn_open_logs"] = "Open log folder",
        ["btn_save_dns"] = "Save DNS & rule-sets",
        ["btn_save_proxy"] = "Save proxy settings",
        ["btn_copy"] = "Copy",

        ["home_server"] = "Server",
        ["home_routing"] = "Routing",
        ["home_mode"] = "Mode",
        ["home_mode_tun"] = "TUN (system-wide)",
        ["home_mode_proxy"] = "System proxy",
        ["home_auto_fastest"] = "Auto (fastest)",
        ["home_no_routing"] = "Off (no active profile)",
        ["home_traffic"] = "Traffic",
        ["home_upload"] = "Upload",
        ["home_download"] = "Download",
        ["home_delay"] = "Delay",
        ["home_delay_sub"] = "through the proxy",
        ["home_connections"] = "Active connections",
        ["home_no_connections"] = "No active connections.",

        ["settings_tray_header"] = "Tray, startup & notifications",
        ["settings_minimize_tray"] = "Minimize to tray when closing window",
        ["settings_minimize_tray_desc"] = "Closing the window keeps xsecure running in the system tray; use Quit in the tray menu to exit completely.",
        ["settings_autostart"] = "Start with Windows (minimized to tray)",
        ["settings_autostart_desc"] = "Launches xsecure minimized in the system tray when you sign in to Windows.",
        ["settings_notifications"] = "Show desktop notifications",
        ["settings_notifications_desc"] = "Displays tray notifications when connecting, disconnecting, or when an error occurs.",

        ["settings_proxy_header"] = "System proxy",
        ["settings_auto_proxy"] = "Automatically configure Windows system proxy",
        ["settings_auto_proxy_desc"] = "Updates Windows Internet Settings when connected in System proxy mode and restores previous settings on disconnect.",
        ["settings_proxy_port"] = "Listen port (HTTP/SOCKS5, 1024–65535; blank = auto)",
        ["settings_proxy_port_desc"] = "Fixed loopback port (127.0.0.1) used in System proxy mode. Leave empty to pick a free port automatically. Takes effect on next connect.",
        ["settings_proxy_bypass"] = "Bypass addresses (semicolon-separated)",

        ["settings_ks"] = "Kill switch",
        ["settings_ks_desc"] = "Blocks all traffic except the tunnel while connected or connecting, and keeps blocking if the engine dies. Requires administrator rights.",
        ["settings_allow_lan"] = "Allow LAN when kill switch is on",
        ["settings_allow_lan_desc"] = "Permits local network and RFC1918 subnets while the kill switch is active.",
        ["settings_autoconnect"] = "Auto-connect when service starts",
        ["settings_autoconnect_desc"] = "Automatically reconnects the last used server and mode on service startup.",
        ["settings_dns"] = "DNS & rule-sets",
        ["settings_remote_dns"] = "Remote DNS (proxied queries)",
        ["settings_local_dns"] = "Local DNS (direct queries, optional)",
        ["settings_geoip_url"] = "GeoIP rule-set URL template (optional)",
        ["settings_geosite_url"] = "GeoSite rule-set URL template (optional)",
        ["settings_language"] = "Language",

        ["tray_open"] = "Open xsecure",
        ["tray_connect"] = "Connect",
        ["tray_disconnect"] = "Disconnect",
        ["tray_cancel"] = "Cancel",
        ["tray_routing"] = "Routing profile",
        ["tray_server"] = "Switch server",
        ["tray_quit"] = "Quit",

        ["notify_connected"] = "Connected",
        ["notify_disconnected"] = "Disconnected",
        ["notify_failed"] = "Connection failed",
    };

    private static readonly Dictionary<string, string> Fa = new()
    {
        ["app_title"] = "xsecure",
        ["nav_home"] = "خانه",
        ["nav_servers"] = "سرورها",
        ["nav_split"] = "تونل‌سازی تفکیکی",
        ["nav_subscriptions"] = "اشتراک‌ها",
        ["nav_logs"] = "گزارش‌ها",
        ["nav_settings"] = "تنظیمات",

        ["service_not_running"] = "سرویس در حال اجرا نیست",
        ["connecting_pipe"] = "در حال اتصال…",
        ["state_stopped"] = "قطع شده",
        ["state_starting"] = "در حال اتصال…",
        ["state_running"] = "متصل",
        ["state_reconnecting"] = "در حال اتصال مجدد…",
        ["state_failed"] = "خطا",

        ["btn_connect"] = "اتصال",
        ["btn_disconnect"] = "قطع اتصال",
        ["btn_cancel"] = "لغو",
        ["btn_import"] = "افزودن",
        ["btn_paste"] = "چسباندن از حافظه",
        ["btn_import_file"] = "وارد کردن فایل .conf…",
        ["btn_clear"] = "پاک کردن",
        ["btn_test_all"] = "تست همه",
        ["btn_refresh"] = "بروزرسانی",
        ["btn_copy_link"] = "کپی لینک",
        ["btn_remove"] = "حذف",
        ["btn_save"] = "ذخیره",
        ["btn_save_activate"] = "ذخیره و فعال‌سازی",
        ["btn_reload"] = "بارگذاری مجدد",
        ["btn_new"] = "جدید",
        ["btn_delete"] = "حذف",
        ["btn_pick_app"] = "انتخاب برنامه…",
        ["btn_browse_exe"] = "انتخاب فایل .exe…",
        ["btn_presets"] = "افزودن پیش‌فرض",
        ["btn_add"] = "افزودن",
        ["btn_refresh_all"] = "بروزرسانی همه",
        ["btn_open_logs"] = "باز کردن پوشه گزارش‌ها",
        ["btn_save_dns"] = "ذخیره DNS و قوانین",
        ["btn_save_proxy"] = "ذخیره تنظیمات پروکسی",
        ["btn_copy"] = "کپی",

        ["home_server"] = "سرور",
        ["home_routing"] = "مسیریابی",
        ["home_mode"] = "حالت",
        ["home_mode_tun"] = "TUN (سراسری سیستم)",
        ["home_mode_proxy"] = "پروکسی سیستم",
        ["home_auto_fastest"] = "خودکار (سریع‌ترین)",
        ["home_no_routing"] = "خاموش (بدون پروفایل فعال)",
        ["home_traffic"] = "ترافیک",
        ["home_upload"] = "آپلود",
        ["home_download"] = "دانلود",
        ["home_delay"] = "تاخیر",
        ["home_delay_sub"] = "از طریق پروکسی",
        ["home_connections"] = "اتصال‌های فعال",
        ["home_no_connections"] = "اتصال فعالی وجود ندارد.",

        ["settings_tray_header"] = "سینی سیستم، اجرا در شروع و اعلان‌ها",
        ["settings_minimize_tray"] = "کوچک شدن به سینی سیستم هنگام بستن پنجره",
        ["settings_minimize_tray_desc"] = "با بستن پنجره، برنامه در سینی سیستم فعال می‌ماند؛ برای خروج کامل از منوی سینی استفاده کنید.",
        ["settings_autostart"] = "اجرا همراه با ویندوز (در سینی سیستم)",
        ["settings_autostart_desc"] = "با ورود به ویندوز، برنامه به صورت کوچک‌شده در سینی سیستم اجرا می‌شود.",
        ["settings_notifications"] = "نمایش اعلان‌های دسکتاپ",
        ["settings_notifications_desc"] = "هنگام اتصال، قطع اتصال یا بروز خطا اعلان نمایش می‌دهد.",

        ["settings_proxy_header"] = "پروکسی سیستم",
        ["settings_auto_proxy"] = "تنظیم خودکار پروکسی سیستم ویندوز",
        ["settings_auto_proxy_desc"] = "در حالت پروکسی سیستم تنظیمات اینترنت ویندوز را به‌طور خودکار تنظیم و هنگام قطع بازگردانی می‌کند.",
        ["settings_proxy_port"] = "پورت شنود (HTTP/SOCKS5، بازه 1024–65535؛ خالی = خودکار)",
        ["settings_proxy_port_desc"] = "پورت ثابت لوپ‌بک (127.0.0.1) در حالت پروکسی سیستم. برای انتخاب خودکار پورت آزاد آن را خالی بگذارید. از اتصال بعدی اعمال می‌شود.",
        ["settings_proxy_bypass"] = "آدرس‌های استثنا (جداشده با سمی‌کالن)",

        ["settings_ks"] = "کلید قطع اضطراری (Kill Switch)",
        ["settings_ks_desc"] = "تمام ترافیک به جز تونل را هنگام اتصال مسدود می‌کند و در صورت توقف موتور ارتباط را قطع نگه می‌دارد.",
        ["settings_allow_lan"] = "اجازه دسترسی شبکه محلی هنگام فعال بودن Kill Switch",
        ["settings_allow_lan_desc"] = "اجازه دسترسی به شبکه‌های محلی هنگام مسدود بودن ترافیک.",
        ["settings_autoconnect"] = "اتصال خودکار هنگام شروع سرویس",
        ["settings_autoconnect_desc"] = "پس از راه‌اندازی سرویس به آخرین سرور متصل می‌شود.",
        ["settings_dns"] = "DNS و قوانین جغرافیایی",
        ["settings_remote_dns"] = "DNS راه‌دور (کوئری‌های پروکسی‌شده)",
        ["settings_local_dns"] = "DNS محلی (کوئری‌های مستقیم، اختیاری)",
        ["settings_geoip_url"] = "الگوی آدرس GeoIP (اختیاری)",
        ["settings_geosite_url"] = "الگوی آدرس GeoSite (اختیاری)",
        ["settings_language"] = "زبان / Language",

        ["tray_open"] = "باز کردن xsecure",
        ["tray_connect"] = "اتصال",
        ["tray_disconnect"] = "قطع اتصال",
        ["tray_cancel"] = "لغو",
        ["tray_routing"] = "پروفایل مسیریابی",
        ["tray_server"] = "تغییر سرور",
        ["tray_quit"] = "خروج",

        ["notify_connected"] = "متصل شد",
        ["notify_disconnected"] = "قطع شد",
        ["notify_failed"] = "خطا در اتصال",
    };

    public static event Action? LanguageChanged;

    public static string Language
    {
        get => UiSettings.Current.Language;
        set
        {
            var normalized = value == "fa" ? "fa" : "en";
            if (UiSettings.Current.Language == normalized) return;
            UiSettings.Current.Language = normalized;
            UiSettings.Save();
            LanguageChanged?.Invoke();
        }
    }

    public static bool IsRtl => UiSettings.Current.Language == "fa";

    public static string T(string key)
    {
        if (UiSettings.Current.Language == "fa" && Fa.TryGetValue(key, out var fa)) return fa;
        return En.TryGetValue(key, out var en) ? en : key;
    }
}
