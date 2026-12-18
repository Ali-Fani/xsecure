// SPDX-License-Identifier: MIT

//! System tray icon and localized menu (EN / FA) built on Tauri v2 `TrayIconBuilder`.

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

const TRAY_ID: &str = "xsecure-tray";
const MENU_OPEN: &str = "tray_open";
const MENU_TOGGLE: &str = "tray_toggle";
const MENU_QUIT: &str = "tray_quit";

fn labels(rtl: bool, connected: bool) -> (&'static str, &'static str, &'static str) {
    if rtl {
        let toggle = if connected { "قطع اتصال" } else { "اتصال" };
        ("باز کردن XSecure", toggle, "خروج")
    } else {
        let toggle = if connected { "Disconnect" } else { "Connect" };
        ("Open XSecure", toggle, "Quit")
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    let settings = crate::ui_settings::get();
    let (open_lbl, toggle_lbl, quit_lbl) = labels(settings.is_rtl(), false);

    let open = MenuItem::with_id(app, MENU_OPEN, open_lbl, true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, MENU_TOGGLE, toggle_lbl, true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, MENU_QUIT, quit_lbl, true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&toggle, &sep, &open, &quit])?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("XSecure")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            MENU_OPEN => show_main_window(app),
            MENU_TOGGLE => {
                let _ = app.emit("tray://toggle-connect", ());
            }
            MENU_QUIT => {
                if let Some(bridge) = app.try_state::<std::sync::Arc<crate::ipc_bridge::IpcBridge>>() {
                    bridge.shutdown();
                }
                crate::system_proxy::restore();
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}

pub fn update_status(app: &AppHandle, tooltip: &str, connected: bool) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let _ = tray.set_tooltip(Some(tooltip));

    let settings = crate::ui_settings::get();
    let (open_lbl, toggle_lbl, quit_lbl) = labels(settings.is_rtl(), connected);
    if let (Ok(open), Ok(toggle), Ok(sep), Ok(quit)) = (
        MenuItem::with_id(app, MENU_OPEN, open_lbl, true, None::<&str>),
        MenuItem::with_id(app, MENU_TOGGLE, toggle_lbl, true, None::<&str>),
        PredefinedMenuItem::separator(app),
        MenuItem::with_id(app, MENU_QUIT, quit_lbl, true, None::<&str>),
    ) && let Ok(menu) = Menu::with_items(app, &[&toggle, &sep, &open, &quit])
    {
        let _ = tray.set_menu(Some(menu));
    }
}
