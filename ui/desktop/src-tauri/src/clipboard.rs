// SPDX-License-Identifier: MIT

//! Native clipboard text read. The frontend falls back to `navigator.clipboard`
//! when this command returns an error on non-Windows platforms.
//!
//! Clipboard contents are never logged and never included in error messages.

/// Maximum number of bytes of UTF-8 text returned to the frontend.
const MAX_CLIPBOARD_TEXT_BYTES: usize = 1024 * 1024;

/// Decodes clipboard UTF-16 data: stops at the first NUL, decodes lossily
/// (unpaired surrogates become U+FFFD), and truncates the result to
/// `MAX_CLIPBOARD_TEXT_BYTES` on a char boundary.
#[cfg_attr(not(windows), allow(dead_code))]
fn decode_utf16_clipboard(units: &[u16]) -> String {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let mut text = String::from_utf16_lossy(&units[..end]);
    if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
        let mut cut = MAX_CLIPBOARD_TEXT_BYTES;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    text
}

#[cfg(windows)]
#[tauri::command]
pub fn read_clipboard_text() -> Result<String, String> {
    use std::thread::sleep;
    use std::time::Duration;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;
    const OPEN_ATTEMPTS: u32 = 5;
    // Read at most this many UTF-16 code units (2 MiB of bytes).
    const MAX_UNITS: usize = MAX_CLIPBOARD_TEXT_BYTES;

    let mut opened = false;
    for attempt in 0..OPEN_ATTEMPTS {
        // SAFETY: OpenClipboard with a null owner is a plain Win32 call with no pointer arguments.
        if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
            opened = true;
            break;
        }
        if attempt + 1 < OPEN_ATTEMPTS {
            sleep(Duration::from_millis(20));
        }
    }
    if !opened {
        return Err("clipboard is busy".into());
    }

    let result = (|| -> Result<String, String> {
        // SAFETY: the clipboard is open on this thread.
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if handle.is_null() {
            return Ok(String::new());
        }
        // SAFETY: `handle` is a valid HGLOBAL returned by GetClipboardData; it is
        // unlocked below before the clipboard is closed.
        let ptr = unsafe { GlobalLock(handle) } as *const u16;
        if ptr.is_null() {
            return Err("failed to lock clipboard memory".into());
        }
        let byte_len = unsafe { GlobalSize(handle) };
        let units_len = (byte_len / 2).min(MAX_UNITS);
        // SAFETY: the locked block holds at least `byte_len` bytes, so `units_len`
        // u16 units (<= byte_len / 2) are in bounds and u16-aligned.
        let units = unsafe { std::slice::from_raw_parts(ptr, units_len) };
        let text = decode_utf16_clipboard(units);
        // SAFETY: matches the successful GlobalLock above.
        unsafe { GlobalUnlock(handle) };
        Ok(text)
    })();

    // SAFETY: we opened the clipboard above; always close it, even on error.
    unsafe { CloseClipboard() };
    result
}

#[cfg(not(windows))]
#[tauri::command]
pub fn read_clipboard_text() -> Result<String, String> {
    Err("native clipboard unavailable".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_stops_at_nul() {
        let units: Vec<u16> = "ab\0cd".encode_utf16().collect();
        assert_eq!(decode_utf16_clipboard(&units), "ab");
    }

    #[test]
    fn decode_empty_is_empty() {
        assert_eq!(decode_utf16_clipboard(&[]), "");
        assert_eq!(decode_utf16_clipboard(&[0, 0x61]), "");
    }

    #[test]
    fn decode_without_nul_keeps_all_text() {
        let units: Vec<u16> = "héllo €".encode_utf16().collect();
        assert_eq!(decode_utf16_clipboard(&units), "héllo €");
    }

    #[test]
    fn decode_truncates_oversize_text_to_limit() {
        let units = vec![u16::from(b'a'); MAX_CLIPBOARD_TEXT_BYTES + 1000];
        let text = decode_utf16_clipboard(&units);
        assert_eq!(text.len(), MAX_CLIPBOARD_TEXT_BYTES);
        assert!(text.bytes().all(|b| b == b'a'));
    }

    #[test]
    fn decode_truncation_respects_char_boundary() {
        // '€' is 3 bytes in UTF-8; 1 MiB is not a multiple of 3, so the cut must back off.
        let units = vec![0x20ACu16; 400_000];
        let text = decode_utf16_clipboard(&units);
        assert!(text.len() <= MAX_CLIPBOARD_TEXT_BYTES);
        assert_eq!(text.len(), MAX_CLIPBOARD_TEXT_BYTES - 1);
        assert!(text.chars().all(|c| c == '€'));
    }

    #[test]
    fn decode_replaces_unpaired_surrogate() {
        let units = [0xD800u16, 0x61];
        assert_eq!(decode_utf16_clipboard(&units), "\u{FFFD}a");
    }
}
