# xsecure Browser Extension (MV3)

Zero-dependency Manifest V3 extension for **Chrome**, **Edge**, and **Firefox** that communicates with `xsecure-service` through the `com.xsecure.native` native messaging host ([ADR 0009](../../docs/adr/0009-browser-extension.md)).

## Build

Requires Node.js (tested on Node v24):

```powershell
node extensions/browser/build.mjs
```

This generates valid PNG icons in `src/icons/` and writes unpacked extension packages to:
- `extensions/browser/dist/chrome/` (Chrome & Edge)
- `extensions/browser/dist/firefox/` (Firefox)

## Test

```powershell
node --test extensions/browser/tests/*.test.mjs
```

## Load Unpacked

### Chrome / Edge
1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `extensions/browser/dist/chrome/`.
4. Copy the generated extension ID (e.g. `abcdefghijklmnopqrstuvwxyzabcdef`).

### Firefox
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and select `extensions/browser/dist/firefox/manifest.json`.
3. The add-on ID is pinned to `xsecure@xsecure.local`.

## Native Messaging Host Registration (Dev)

Ensure `xsecure-native-host.exe` is built (`cargo build -p xsecure-native-host`) and register `com.xsecure.native`:

- **Chrome / Edge (Windows Registry):**
  `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.xsecure.native` (or `Microsoft\Edge\...`) default string value pointing to a JSON manifest with `"allowed_origins": ["chrome-extension://<YOUR_EXTENSION_ID>/"]`.
- **Firefox (Windows Registry):**
  `HKCU\Software\Mozilla\NativeMessagingHosts\com.xsecure.native` default string value pointing to a JSON manifest with `"allowed_extensions": ["xsecure@xsecure.local"]`.

## Permissions

Declared in `manifest.chrome.json` and `manifest.firefox.json`. Permissions marked "required" are granted at install.

| Permission | Chrome / Edge | Firefox | Used for |
|---|---|---|---|
| `nativeMessaging` | required | required | Talking to `com.xsecure.native` |
| `storage` | required | required | UI settings and recent site-rule history (no secrets) |
| `activeTab` | required | required | Reading the current tab for the popup |
| `contextMenus` | required | required | "Route this site" and import menu items |
| `webRequest` | required | required | Observing the hosts a tab loads, for related domains |
| `<all_urls>` | required (host) | required | Lets that observation run on any site |
| `proxy` | required | optional | Browser-only mode (per-browser proxy) |
| `privacy` | optional | optional | WebRTC leak protection |
| `notifications` | optional | optional | Connection status notifications |

The extension never reads credentials: it stores no passwords, keys or subscription URLs, and it never exports profiles.

## Credits & Inspirations

The failed/timed-out resource detector, per-tab resource status workflow, and quick tab-reload UX in `extensions/browser/` were inspired by **Proxy SwitchyOmega** (`https://github.com/FelisCatus/SwitchyOmega`) and **SwitchyOmega-V3** (`https://github.com/mrfanii/SwitchyOmega-V3`). All code in `extensions/browser/` is a clean-room `MIT` implementation written from scratch with no `GPL-3.0` code copied.
