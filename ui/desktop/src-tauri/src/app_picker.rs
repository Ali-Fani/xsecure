// SPDX-License-Identifier: MIT

//! Unprivileged application discovery and icon extraction for Visual Split Tunneling.
//!
//! Runs purely in the interactive user session (never sends arbitrary user paths
//! to the privileged service during discovery) and returns base64-encoded PNG icons.

use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEntry {
    /// Executable base name (e.g. `Discord.exe`), used for resilient `AppMatch::Name` rules.
    pub name: String,
    /// Human-friendly display label (e.g. `Discord`).
    pub display_name: String,
    /// Full filesystem path when known.
    pub path: String,
    /// Process ID when discovered via the running process scanner.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Base64-encoded PNG icon bytes (without `data:` prefix), or `None` if unavailable.
    #[serde(alias = "icon_png_base64", skip_serializing_if = "Option::is_none")]
    pub icon_base64: Option<String>,
    /// Source category (`"running"` or `"installed"`).
    pub source: String,
}

/// Core Windows plumbing executables hidden from the running-apps picker so users
/// see desktop applications rather than dozens of background host processes.
#[cfg(windows)]
const IGNORED_SYSTEM_PROCESSES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "conhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "dllhost.exe",
    "searchindexer.exe",
    "spoolsv.exe",
    "audiodg.exe",
    "ctfmon.exe",
    "textinputhost.exe",
    "applicationframehost.exe",
    "systemsettingsbroker.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "dashost.exe",
    "wudfhost.exe",
    "wmiprvse.exe",
    "memory compression",
    "xsecure-service.exe",
    "xsecure-ui.exe",
    "xsecure-native-host.exe",
];

fn clean_display_name(exe_name: &str) -> String {
    let stem = exe_name
        .strip_suffix(".exe")
        .or_else(|| exe_name.strip_suffix(".EXE"))
        .unwrap_or(exe_name);
    if stem.is_empty() {
        exe_name.to_string()
    } else {
        let mut chars = stem.chars();
        match chars.next() {
            Some(first) if first.is_ascii_lowercase() => {
                first.to_ascii_uppercase().to_string() + chars.as_str()
            }
            _ => stem.to_string(),
        }
    }
}

fn is_installer_or_uninstaller(stem_lower: &str) -> bool {
    stem_lower.contains("unins")
        || stem_lower.contains("uninstall")
        || stem_lower == "setup"
        || stem_lower.starts_with("update")
        || stem_lower.contains("updater")
        || stem_lower.contains("crashpad")
}

/// Encodes a tight `width x height` RGBA8 pixel buffer into a valid PNG using
/// uncompressed (stored) deflate blocks — zero external image/compression crates.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let expected = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if width == 0 || height == 0 || rgba.len() != expected {
        return None;
    }

    let row_bytes = (width as usize) * 4;
    let mut raw = Vec::with_capacity((row_bytes + 1) * (height as usize));
    for y in 0..(height as usize) {
        raw.push(0); // filter type 0 (None)
        let start = y * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    // Wrap raw scanlines in zlib stream with stored deflate blocks (max 65535 bytes/block).
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.extend_from_slice(&[0x78, 0x01]); // CMF=8 (deflate), CINFO=7 (32K), FLG (check bits OK)
    let mut offset = 0usize;
    if raw.is_empty() {
        zlib.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        while offset < raw.len() {
            let chunk_len = (raw.len() - offset).min(65_535);
            let is_final = offset + chunk_len == raw.len();
            zlib.push(u8::from(is_final)); // BFINAL | BTYPE=00 (stored)
            let len_u16 = chunk_len as u16;
            let nlen = !len_u16;
            zlib.extend_from_slice(&len_u16.to_le_bytes());
            zlib.extend_from_slice(&nlen.to_le_bytes());
            zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(zlib.len() + 64);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &zlib);
    write_png_chunk(&mut out, b"IEND", &[]);
    Some(out)
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Minimal clean-room MS-SHLLINK (`.lnk`) local executable path extractor.
/// Reads `LinkInfo.LocalBasePath` / `LocalBasePathUnicode` without COM boilerplate.
pub fn parse_lnk_target(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 76 {
        return None;
    }
    let header_size = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    if header_size != 0x4C {
        return None;
    }
    let link_flags = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
    let has_link_target_id_list = (link_flags & 0x01) != 0;
    let has_link_info = (link_flags & 0x02) != 0;
    if !has_link_info {
        return None;
    }

    let mut pos = 76usize;
    if has_link_target_id_list {
        let id_list_size = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
        pos = pos.checked_add(2)?.checked_add(id_list_size)?;
    }

    let info_start = pos;
    let info_size = u32::from_le_bytes(bytes.get(info_start..info_start + 4)?.try_into().ok()?) as usize;
    let info_header_size =
        u32::from_le_bytes(bytes.get(info_start + 4..info_start + 8)?.try_into().ok()?) as usize;
    let info_flags =
        u32::from_le_bytes(bytes.get(info_start + 8..info_start + 12)?.try_into().ok()?);
    let info_end = info_start.checked_add(info_size)?;
    if info_end > bytes.len() || info_header_size < 28 {
        return None;
    }
    let volume_id_and_local_base_path = (info_flags & 0x01) != 0;
    if !volume_id_and_local_base_path {
        return None;
    }

    // Prefer Unicode LocalBasePathOffsetUnicode when LinkInfoHeaderSize >= 0x24.
    if info_header_size >= 0x24 && info_start + 32 <= info_end {
        let unicode_off =
            u32::from_le_bytes(bytes.get(info_start + 28..info_start + 32)?.try_into().ok()?)
                as usize;
        if unicode_off > 0 && info_start + unicode_off < info_end {
            let slice = &bytes[info_start + unicode_off..info_end];
            let mut u16s = Vec::new();
            for pair in slice.chunks_exact(2) {
                let ch = u16::from_le_bytes([pair[0], pair[1]]);
                if ch == 0 {
                    break;
                }
                u16s.push(ch);
            }
            if !u16s.is_empty() {
                return Some(String::from_utf16_lossy(&u16s));
            }
        }
    }

    let local_base_off =
        u32::from_le_bytes(bytes.get(info_start + 16..info_start + 20)?.try_into().ok()?) as usize;
    if local_base_off == 0 || info_start + local_base_off >= info_end {
        return None;
    }
    let slice = &bytes[info_start + local_base_off..info_end];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = String::from_utf8_lossy(&slice[..end]).into_owned();
    if text.is_empty() { None } else { Some(text) }
}

fn collect_shortcuts(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
    if depth == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_shortcuts(&path, depth - 1, out);
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
        {
            out.push(path);
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsStr;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC,
        GetDIBits, GetObjectW, ReleaseDC,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows_sys::Win32::UI::Shell::{
        SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGetFileInfoW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn query_process_image_path(pid: u32) -> Option<String> {
        if pid == 0 || pid == 4 {
            return None;
        }
        // SAFETY: Limited query access only; handle is closed immediately after query.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: buf holds `len` UTF-16 code units.
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        // SAFETY: handle acquired from OpenProcess.
        unsafe { CloseHandle(handle) };
        if ok == 0 || len == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }

    pub fn list_running_apps(include_icons: bool) -> Vec<AppEntry> {
        let mut map: BTreeMap<String, AppEntry> = BTreeMap::new();
        // SAFETY: TH32CS_SNAPPROCESS returns a process snapshot handle or INVALID_HANDLE_VALUE.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return Vec::new();
        }

        let mut pe: PROCESSENTRY32W = unsafe { zeroed() };
        pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: pe.dwSize initialized before Process32FirstW.
        let mut ok = unsafe { Process32FirstW(snap, &mut pe) };
        while ok != 0 {
            let end = pe
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(pe.szExeFile.len());
            let name = String::from_utf16_lossy(&pe.szExeFile[..end]);
            let key = name.to_ascii_lowercase();
            if !key.is_empty()
                && !IGNORED_SYSTEM_PROCESSES.contains(&key.as_str())
                && !map.contains_key(&key)
                && let Some(path) = query_process_image_path(pe.th32ProcessID)
            {
                let icon_base64 = if include_icons {
                    extract_icon_png_base64(&path)
                } else {
                    None
                };
                map.insert(
                    key,
                    AppEntry {
                        display_name: clean_display_name(&name),
                        name,
                        path,
                        pid: Some(pe.th32ProcessID),
                        icon_base64,
                        source: "running".to_string(),
                    },
                );
            }
            // SAFETY: snap is valid, pe initialized by Process32FirstW/NextW.
            ok = unsafe { Process32NextW(snap, &mut pe) };
        }
        // SAFETY: snap acquired from CreateToolhelp32Snapshot.
        unsafe { CloseHandle(snap) };

        let mut out: Vec<AppEntry> = map.into_values().collect();
        out.sort_by_key(|a| a.display_name.to_ascii_lowercase());
        out
    }

    pub fn list_installed_apps(include_icons: bool) -> Vec<AppEntry> {
        let mut roots = Vec::new();
        if let Ok(appdata) = std::env::var("APPDATA") {
            roots.push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
        }
        if let Ok(programdata) = std::env::var("PROGRAMDATA") {
            roots.push(PathBuf::from(programdata).join(r"Microsoft\Windows\Start Menu\Programs"));
        }

        let mut shortcuts = Vec::new();
        for root in roots {
            collect_shortcuts(&root, 4, &mut shortcuts);
        }

        let mut map: BTreeMap<String, AppEntry> = BTreeMap::new();
        for lnk in shortcuts {
            let Ok(bytes) = std::fs::read(&lnk) else {
                continue;
            };
            let Some(target) = parse_lnk_target(&bytes) else {
                continue;
            };
            let target_path = Path::new(&target);
            if !target_path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                || !target_path.exists()
            {
                continue;
            }
            let Some(exe_name) = target_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let stem_lower = target_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if is_installer_or_uninstaller(&stem_lower) {
                continue;
            }
            let key = exe_name.to_ascii_lowercase();
            if IGNORED_SYSTEM_PROCESSES.contains(&key.as_str()) || map.contains_key(&key) {
                continue;
            }
            let display_name = lnk
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.trim().is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| clean_display_name(exe_name));
            let icon_base64 = if include_icons {
                extract_icon_png_base64(&target)
            } else {
                None
            };
            map.insert(
                key,
                AppEntry {
                    name: exe_name.to_string(),
                    display_name,
                    path: target,
                    pid: None,
                    icon_base64,
                    source: "installed".to_string(),
                },
            );
        }

        let mut out: Vec<AppEntry> = map.into_values().collect();
        out.sort_by_key(|a| a.display_name.to_ascii_lowercase());
        out
    }

    pub fn extract_icon_png_base64(path: &str) -> Option<String> {
        let wide = to_wide(path);
        let mut sfi: SHFILEINFOW = unsafe { zeroed() };
        // SAFETY: wide is NUL-terminated; SHGFI_ICON returns an HICON owned by caller.
        let res = unsafe {
            SHGetFileInfoW(
                wide.as_ptr(),
                0,
                &mut sfi,
                size_of::<SHFILEINFOW>() as u32,
                SHGFI_ICON | SHGFI_LARGEICON,
            )
        };
        if res == 0 || sfi.hIcon.is_null() {
            return None;
        }

        let encoded = hicon_to_png_base64(sfi.hIcon);
        // SAFETY: HICON returned by SHGetFileInfoW must be destroyed by caller.
        unsafe { DestroyIcon(sfi.hIcon) };
        encoded
    }

    fn hicon_to_png_base64(hicon: windows_sys::Win32::UI::WindowsAndMessaging::HICON) -> Option<String> {
        let mut info: ICONINFO = unsafe { zeroed() };
        // SAFETY: info receives bitmap handles owned by caller.
        if unsafe { GetIconInfo(hicon, &mut info) } == 0 {
            return None;
        }

        let result = (|| {
            if info.hbmColor.is_null() {
                return None;
            }
            let mut bm: BITMAP = unsafe { zeroed() };
            // SAFETY: querying color bitmap dimensions.
            let got = unsafe {
                GetObjectW(
                    info.hbmColor,
                    size_of::<BITMAP>() as i32,
                    (&mut bm as *mut BITMAP).cast(),
                )
            };
            if got == 0 || bm.bmWidth <= 0 || bm.bmHeight <= 0 {
                return None;
            }
            let width = bm.bmWidth as u32;
            let height = bm.bmHeight as u32;
            if width > 256 || height > 256 {
                return None;
            }

            let mut bi: BITMAPINFO = unsafe { zeroed() };
            bi.bmiHeader = BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..unsafe { zeroed() }
            };

            let mut bgra = vec![0u8; (width as usize) * (height as usize) * 4];
            // SAFETY: screen DC used solely for GetDIBits and released immediately.
            let hdc = unsafe { GetDC(ptr::null_mut()) };
            if hdc.is_null() {
                return None;
            }
            let lines = unsafe {
                GetDIBits(
                    hdc,
                    info.hbmColor,
                    0,
                    height,
                    bgra.as_mut_ptr().cast(),
                    &mut bi,
                    DIB_RGB_COLORS,
                )
            };
            unsafe { ReleaseDC(ptr::null_mut(), hdc) };
            if lines == 0 {
                return None;
            }

            // Convert BGRA to RGBA; if all alpha bytes are zero (legacy icon), treat as opaque.
            let mut any_alpha = false;
            for px in bgra.chunks_exact_mut(4) {
                px.swap(0, 2);
                if px[3] != 0 {
                    any_alpha = true;
                }
            }
            if !any_alpha {
                for px in bgra.chunks_exact_mut(4) {
                    px[3] = 255;
                }
            }

            let png = encode_rgba_png(width, height, &bgra)?;
            Some(base64::engine::general_purpose::STANDARD.encode(png))
        })();

        // SAFETY: ICONINFO bitmaps must be deleted by caller.
        unsafe {
            if !info.hbmColor.is_null() {
                DeleteObject(info.hbmColor);
            }
            if !info.hbmMask.is_null() {
                DeleteObject(info.hbmMask);
            }
        }
        result
    }

    pub fn pick_exe_dialog() -> Option<String> {
        // Double-NUL terminated Win32 filter string.
        let filter: Vec<u16> = "Executable Files (*.exe)\0*.exe\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let mut file_buf = vec![0u16; 1024];
        let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
        ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as u32;
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        // SAFETY: ofn points to valid UTF-16 buffers for the duration of the modal dialog.
        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok == 0 {
            return None;
        }
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        let path = String::from_utf16_lossy(&file_buf[..end]);
        if path.is_empty() { None } else { Some(path) }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn list_running_apps(_include_icons: bool) -> Vec<AppEntry> {
        Vec::new()
    }

    pub fn list_installed_apps(_include_icons: bool) -> Vec<AppEntry> {
        Vec::new()
    }

    pub fn extract_icon_png_base64(_path: &str) -> Option<String> {
        None
    }

    pub fn pick_exe_dialog() -> Option<String> {
        None
    }
}

pub fn list_running_apps(include_icons: bool) -> Vec<AppEntry> {
    imp::list_running_apps(include_icons)
}

pub fn list_installed_apps(include_icons: bool) -> Vec<AppEntry> {
    imp::list_installed_apps(include_icons)
}

#[allow(dead_code)]
pub fn extract_icon_png_base64(path: &str) -> Option<String> {
    imp::extract_icon_png_base64(path)
}

pub fn pick_exe_dialog() -> Option<String> {
    imp::pick_exe_dialog()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_rgba_png_produces_valid_signature_and_chunks() {
        let rgba = vec![
            255, 0, 0, 255, 0, 255, 0, 255, // row 0
            0, 0, 255, 255, 255, 255, 255, 128, // row 1
        ];
        let png = encode_rgba_png(2, 2, &rgba).expect("valid png");
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert!(png.ends_with(b"IEND\xaeB`\x82"));
    }

    #[test]
    fn encode_rgba_png_rejects_mismatched_buffer() {
        assert!(encode_rgba_png(0, 1, &[]).is_none());
        assert!(encode_rgba_png(2, 2, &[0u8; 4]).is_none());
    }

    #[test]
    fn parse_lnk_target_extracts_local_base_path() {
        let mut buf = vec![0u8; 76];
        buf[0..4].copy_from_slice(&0x4Cu32.to_le_bytes()); // HeaderSize
        buf[20..24].copy_from_slice(&0x02u32.to_le_bytes()); // HasLinkInfo only

        let target = b"C:\\Program Files\\App\\app.exe\0";
        let info_header_size = 28u32;
        let local_base_off = info_header_size;
        let info_size = info_header_size + target.len() as u32;
        let mut info = vec![0u8; info_size as usize];
        info[0..4].copy_from_slice(&info_size.to_le_bytes());
        info[4..8].copy_from_slice(&info_header_size.to_le_bytes());
        info[8..12].copy_from_slice(&0x01u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        info[16..20].copy_from_slice(&local_base_off.to_le_bytes());
        info[local_base_off as usize..].copy_from_slice(target);
        buf.extend_from_slice(&info);

        assert_eq!(
            parse_lnk_target(&buf).as_deref(),
            Some(r"C:\Program Files\App\app.exe")
        );
    }

    #[test]
    fn parse_lnk_target_rejects_invalid_header() {
        assert!(parse_lnk_target(&[0u8; 10]).is_none());
        assert!(parse_lnk_target(&[0u8; 80]).is_none());
    }

    #[test]
    fn display_name_and_installer_filters_work() {
        assert_eq!(clean_display_name("discord.exe"), "Discord");
        assert_eq!(clean_display_name("Telegram.exe"), "Telegram");
        assert!(is_installer_or_uninstaller("unins000"));
        assert!(is_installer_or_uninstaller("setup"));
        assert!(!is_installer_or_uninstaller("discord"));
    }
}
