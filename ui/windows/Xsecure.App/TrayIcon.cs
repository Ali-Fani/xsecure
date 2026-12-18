// SPDX-License-Identifier: MIT

using System.Runtime.InteropServices;
using Xsecure.App.Ipc;

namespace Xsecure.App;

/// <summary>
/// Win32 system tray icon + context menu + balloon notifications for unpackaged WinUI 3.
/// Runs its own invisible message window on the UI thread so callbacks execute safely on the dispatcher.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    private const uint WmApp = 0x8000;
    private const uint WmTrayIcon = WmApp + 1;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmLButtonDblClk = 0x0203;
    private const uint WmRButtonUp = 0x0205;
    private const uint WmContextMenu = 0x007B;
    private const uint WmQueryEndSession = 0x0011;
    private const uint WmEndSession = 0x0016;

    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;

    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;
    private const uint NifInfo = 0x00000010;

    private const uint NiifInfo = 0x00000001;
    private const uint NiifError = 0x00000003;

    private const uint MfString = 0x00000000;
    private const uint MfSeparator = 0x00000800;
    private const uint MfPopup = 0x00000010;
    private const uint MfChecked = 0x00000008;
    private const uint MfGrayed = 0x00000001;

    private const uint TpmRightButton = 0x0002;
    private const uint TpmReturnCmd = 0x0100;
    private const uint TpmNonotify = 0x0080;
    private const uint TpmLayoutRtl = 0x8000;

    private const uint WsPopup = 0x80000000;
    private const int IdiApplication = 32512;
    private const uint ImageIcon = 1;
    private const uint LrLoadFromFile = 0x0010;

    private delegate nint WndProc(nint hWnd, uint msg, nuint wParam, nint lParam);

    private readonly WndProc _wndProc;
    private readonly nint _hwnd;
    private readonly nint _hIcon;
    private readonly bool _ownsIcon;
    private readonly uint _wmTaskbarCreated;
    private readonly string _className;
    private RoutingSet _routing = new();
    private List<ProfileSummary> _profiles = [];
    private Status _status = new();
    private bool _disposed;

    public event Action? OpenRequested;
    public event Action? ConnectToggleRequested;
    public event Action? StartServiceRequested;
    public event Action<string>? RoutingSelected;
    public event Action<string>? ProfileSelected;
    public event Action? QuitRequested;

    private readonly Action _onLanguageChanged;

    public TrayIcon()
    {
        _className = "XsecureTray_" + Environment.ProcessId;
        _wndProc = WindowProc;
        _onLanguageChanged = UpdateTooltip;
        var hInst = GetModuleHandleW(null);
        var icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "xsecure.ico");
        var loaded = File.Exists(icoPath)
            ? LoadImageW(0, icoPath, ImageIcon, 16, 16, LrLoadFromFile)
            : 0;
        if (loaded != 0)
        {
            _hIcon = loaded;
            _ownsIcon = true;
        }
        else
        {
            _hIcon = LoadIconW(0, IdiApplication);
            _ownsIcon = false;
        }
        _wmTaskbarCreated = RegisterWindowMessageW("TaskbarCreated");

        var wc = new WNDCLASSEXW
        {
            cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),
            lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProc),
            hInstance = hInst,
            lpszClassName = _className,
        };
        RegisterClassExW(ref wc);

        _hwnd = CreateWindowExW(0, _className, "xsecure-tray", WsPopup, 0, 0, 0, 0, 0, 0, hInst, 0);
        AddIcon();

        var client = ServiceClient.Instance;
        client.StatusChanged += OnStatus;
        client.ConnectionChanged += OnConnection;
        client.RoutingChanged += OnRoutingChanged;
        Strings.LanguageChanged += _onLanguageChanged;
        _ = RefreshRoutingAsync();
        _ = RefreshProfilesAsync();
    }

    private void OnRoutingChanged() => _ = RefreshRoutingAsync();

    public async Task RefreshRoutingAsync()
    {
        if (!ServiceClient.Instance.IsConnected) return;
        try
        {
            _routing = await ServiceClient.Instance.CallAsync<RoutingSet>("routing.list");
        }
        catch (Exception)
        {
            // Keep cached list if service is busy or unavailable.
        }
    }

    public async Task RefreshProfilesAsync()
    {
        if (!ServiceClient.Instance.IsConnected) return;
        try
        {
            _profiles = await ServiceClient.Instance.CallAsync<List<ProfileSummary>>("profiles.list");
        }
        catch (Exception)
        {
            // Keep cached list if service is busy or unavailable.
        }
    }

    public void ShowBalloon(string title, string message, bool isError)
    {
        if (_disposed || _hwnd == 0) return;
        var nid = BaseNid();
        nid.uFlags = NifInfo;
        nid.szInfoTitle = Truncate(title, 63);
        nid.szInfo = Truncate(message, 255);
        nid.dwInfoFlags = isError ? NiifError : NiifInfo;
        Shell_NotifyIconW(NimModify, ref nid);
    }

    private void OnConnection(bool connected)
    {
        if (connected)
        {
            _ = RefreshRoutingAsync();
            _ = RefreshProfilesAsync();
        }
        else
        {
            _profiles = [];
            _status = new Status();
            UpdateTooltip();
        }
    }

    private void OnStatus(Status status)
    {
        _status = status;
        UpdateTooltip();
    }

    private void UpdateTooltip()
    {
        if (_disposed || _hwnd == 0) return;
        var tip = ServiceClient.Instance.IsConnected
            ? $"xsecure — {_status.Label}"
            : $"xsecure — {Strings.T("service_not_running")}";
        var nid = BaseNid();
        nid.uFlags = NifTip;
        nid.szTip = Truncate(tip, 127);
        Shell_NotifyIconW(NimModify, ref nid);
    }

    private void AddIcon()
    {
        if (_hwnd == 0)
        {
            Log.Warn("tray icon message window was not created");
            return;
        }
        var nid = BaseNid();
        nid.uFlags = NifMessage | NifIcon | NifTip;
        nid.uCallbackMessage = WmTrayIcon;
        nid.hIcon = _hIcon;
        nid.szTip = "xsecure";
        if (Shell_NotifyIconW(NimAdd, ref nid))
            Log.Info("tray icon added to notification area");
        else
            Log.Warn($"Shell_NotifyIconW(NIM_ADD) failed (Win32 error {Marshal.GetLastWin32Error()})");
    }

    private NOTIFYICONDATAW BaseNid() => new()
    {
        cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
        hWnd = _hwnd,
        uID = 1,
        szTip = "",
        szInfo = "",
        szInfoTitle = "",
    };

    private nint WindowProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        if (msg == _wmTaskbarCreated && _wmTaskbarCreated != 0)
        {
            AddIcon();
            UpdateTooltip();
            return 0;
        }

        // Logoff/shutdown: allow it (TRUE), then restore the proxy before Windows kills the process.
        if (msg == WmQueryEndSession) return 1;
        if (msg == WmEndSession)
        {
            if (wParam != nuint.Zero) SystemProxy.Restore();
            return 0;
        }

        if (msg == WmTrayIcon)
        {
            var evt = (uint)(lParam.ToInt64() & 0xFFFF);
            if (evt is WmLButtonUp or WmLButtonDblClk)
            {
                OpenRequested?.Invoke();
            }
            else if (evt is WmRButtonUp or WmContextMenu)
            {
                ShowMenu(hwnd);
            }
            return 0;
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    private void ShowMenu(nint hwnd)
    {
        var profilesSnap = _profiles.ToList();
        var routingSnap = _routing.Routing.ToList();
        var activeRouting = _routing.Active;
        _ = RefreshRoutingAsync();
        _ = RefreshProfilesAsync();
        var menu = CreatePopupMenu();
        var sub = CreatePopupMenu();
        var serverSub = CreatePopupMenu();
        var subAttached = false;
        var serverSubAttached = false;
        try
        {
            var connectedToService = ServiceClient.Instance.IsConnected;
            var statusText = connectedToService
                ? _status.Label
                : Strings.T("service_not_running");
            AppendMenuW(menu, MfString | MfGrayed, 0, statusText);
            AppendMenuW(menu, MfSeparator, 0, null);

            if (!connectedToService)
            {
                var svcText = ServiceControl.QueryState() == WinServiceState.NotInstalled
                    ? Strings.T("btn_svc_install_start")
                    : Strings.T("btn_svc_start");
                AppendMenuW(menu, MfString, 4, svcText);
            }

            var toggleText = _status.State switch
            {
                "starting" => Strings.T("tray_cancel"),
                "running" or "reconnecting" => Strings.T("tray_disconnect"),
                "failed" when _status.KillSwitchBlocking => Strings.T("btn_unblock"),
                _ => Strings.T("tray_connect"),
            };
            var toggleFlags = MfString | (connectedToService ? 0u : MfGrayed);
            AppendMenuW(menu, toggleFlags, 2, toggleText);

            if (connectedToService && profilesSnap.Count > 0)
            {
                if (profilesSnap.Count >= 2)
                {
                    var autoFlags = MfString | (_status.ActiveProfileId == "__auto__" ? MfChecked : 0u);
                    AppendMenuW(serverSub, autoFlags, 2000, Strings.T("home_auto_fastest"));
                }
                var count = Math.Min(profilesSnap.Count, 30);
                for (var i = 0; i < count; i++)
                {
                    var p = profilesSnap[i];
                    var flags = MfString | (_status.ActiveProfileId == p.Id ? MfChecked : 0u);
                    AppendMenuW(serverSub, flags, (nuint)(2001 + i), p.Display);
                }
                serverSubAttached = AppendMenuW(menu, MfPopup, (nuint)serverSub, Strings.T("tray_server"));
            }

            if (connectedToService && routingSnap.Count > 0)
            {
                for (var i = 0; i < routingSnap.Count; i++)
                {
                    var rp = routingSnap[i];
                    var flags = MfString | (rp.Id == activeRouting ? MfChecked : 0u);
                    AppendMenuW(sub, flags, (nuint)(1000 + i), rp.Name);
                }
                subAttached = AppendMenuW(menu, MfPopup, (nuint)sub, Strings.T("tray_routing"));
            }

            AppendMenuW(menu, MfSeparator, 0, null);
            AppendMenuW(menu, MfString, 1, Strings.T("tray_open"));
            AppendMenuW(menu, MfString, 3, Strings.T("tray_quit"));

            GetCursorPos(out var pt);
            SetForegroundWindow(hwnd);
            var rtl = Strings.IsRtl ? TpmLayoutRtl : 0u;
            var cmd = TrackPopupMenu(menu, TpmRightButton | TpmReturnCmd | TpmNonotify | rtl, pt.X, pt.Y, 0, hwnd, 0);
            PostMessageW(hwnd, 0, 0, 0);

            if (cmd == 1) OpenRequested?.Invoke();
            else if (cmd == 2) ConnectToggleRequested?.Invoke();
            else if (cmd == 3) QuitRequested?.Invoke();
            else if (cmd == 4) StartServiceRequested?.Invoke();
            else if (cmd == 2000) ProfileSelected?.Invoke("__auto__");
            else if (cmd >= 2001 && cmd - 2001 < profilesSnap.Count)
            {
                ProfileSelected?.Invoke(profilesSnap[cmd - 2001].Id);
            }
            else if (cmd >= 1000 && cmd - 1000 < routingSnap.Count)
            {
                RoutingSelected?.Invoke(routingSnap[cmd - 1000].Id);
            }
        }
        finally
        {
            DestroyMenu(menu);
            if (!subAttached) DestroyMenu(sub);
            if (!serverSubAttached) DestroyMenu(serverSub);
        }
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        var client = ServiceClient.Instance;
        client.StatusChanged -= OnStatus;
        client.ConnectionChanged -= OnConnection;
        client.RoutingChanged -= OnRoutingChanged;
        Strings.LanguageChanged -= _onLanguageChanged;
        if (_hwnd != 0)
        {
            var nid = BaseNid();
            Shell_NotifyIconW(NimDelete, ref nid);
            DestroyWindow(_hwnd);
        }
        if (_ownsIcon && _hIcon != 0) DestroyIcon(_hIcon);
        UnregisterClassW(_className, GetModuleHandleW(null));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSEXW
    {
        public uint cbSize;
        public uint style;
        public nint lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public nint hInstance;
        public nint hIcon;
        public nint hCursor;
        public nint hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public nint hIconSm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public nint hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public nint hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public nint hBalloonIcon;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern nint GetModuleHandleW(string? lpModuleName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint LoadIconW(nint hInstance, nint lpIconName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint LoadImageW(nint hInst, string name, uint type, int cx, int cy, uint fuLoad);

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(nint hIcon);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern ushort RegisterClassExW(ref WNDCLASSEXW lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool UnregisterClassW(string lpClassName, nint hInstance);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterWindowMessageW(string lpString);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint CreateWindowExW(
        uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
        int x, int y, int nWidth, int nHeight, nint hWndParent, nint hMenu, nint hInstance, nint lpParam);

    [DllImport("user32.dll")]
    private static extern bool DestroyWindow(nint hWnd);

    [DllImport("user32.dll")]
    private static extern nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [DllImport("user32.dll")]
    private static extern nint CreatePopupMenu();

    [DllImport("user32.dll")]
    private static extern bool DestroyMenu(nint hMenu);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool AppendMenuW(nint hMenu, uint uFlags, nuint uIDNewItem, string? lpNewItem);

    [DllImport("user32.dll")]
    private static extern int TrackPopupMenu(
        nint hMenu, uint uFlags, int x, int y, int nReserved, nint hWnd, nint prcRect);

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hWnd);

    [DllImport("user32.dll")]
    private static extern bool PostMessageW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NOTIFYICONDATAW lpData);
}
