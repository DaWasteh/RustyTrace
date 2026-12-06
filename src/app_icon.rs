//! Shared RustyTrace application icon and logo loader.
//!
//! Reads directly from the single embedded multi-resolution `assets/rustytrace.ico`
//! (16, 24, 32, 48, 64, 128 px 32-bit BGRA DIB layers + 256 px PNG layer) with zero
//! extra crate dependencies so the `.exe`, window titlebar, taskbar, Alt+Tab switcher,
//! system tray, sidebar, System Tricorder header, and Mini-Mode all display the exact
//! same logo.

use eframe::egui::{self, Color32, ColorImage, Rect, TextureHandle, TextureOptions, Vec2};
use std::sync::Arc;

/// Embedded multi-resolution Windows ICO resource (single source of truth).
pub const RUSTYTRACE_ICO_BYTES: &[u8] = include_bytes!("../assets/rustytrace.ico");

/// Embedded 256×256 PNG logo (used for Linux desktop icon installation).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const RUSTYTRACE_PNG_BYTES: &[u8] = include_bytes!("../assets/rustytrace.png");

/// Pre-filtered 32-bit DIB layer sizes available inside `assets/rustytrace.ico`.
const DIB_LAYER_SIZES: &[u32] = &[16, 24, 32, 48, 64, 128];

struct IcoDirEntry {
    width: u32,
    height: u32,
    offset: usize,
    size: usize,
}

fn parse_ico_directory(data: &[u8]) -> Vec<IcoDirEntry> {
    if data.len() < 6 {
        return Vec::new();
    }
    let reserved = u16::from_le_bytes([data[0], data[1]]);
    let typ = u16::from_le_bytes([data[2], data[3]]);
    let count = u16::from_le_bytes([data[4], data[5]]) as usize;
    if reserved != 0 || typ != 1 || count == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count.min(32));
    for i in 0..count {
        let base = 6 + i * 16;
        let Some(entry) = data.get(base..base + 16) else {
            break;
        };
        let w = if entry[0] == 0 { 256 } else { entry[0] as u32 };
        let h = if entry[1] == 0 { 256 } else { entry[1] as u32 };
        let size = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let offset = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;
        if size > 0 && offset.checked_add(size).is_some_and(|end| end <= data.len()) {
            out.push(IcoDirEntry {
                width: w,
                height: h,
                offset,
                size,
            });
        }
    }
    out
}

/// Decode a 32-bit uncompressed BGRA BMP/DIB ICO entry into top-down RGBA bytes.
fn decode_dib32_to_rgba(slice: &[u8], expected_w: u32, expected_h: u32) -> Option<(u32, u32, Vec<u8>)> {
    if slice.len() < 40 || slice.starts_with(b"\x89PNG") {
        return None;
    }
    let header_size = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    if header_size < 40 || slice.len() < header_size {
        return None;
    }
    let bi_width = i32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]);
    let bi_height = i32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]);
    let bi_planes = u16::from_le_bytes([slice[12], slice[13]]);
    let bi_bpp = u16::from_le_bytes([slice[14], slice[15]]);
    let bi_compression = u32::from_le_bytes([slice[16], slice[17], slice[18], slice[19]]);

    if bi_planes != 1 || bi_bpp != 32 || bi_compression != 0 || bi_width <= 0 || bi_height == 0 {
        return None;
    }
    let w = (bi_width as u32).max(1);
    let top_down = bi_height < 0;
    let abs_h = bi_height.unsigned_abs();
    // Standard ICO BITMAPINFOHEADER stores combined XOR+AND height (2 * h).
    let h = if abs_h == expected_h.saturating_mul(2) {
        expected_h
    } else if abs_h >= 2 && abs_h % 2 == 0 && w == expected_w {
        abs_h / 2
    } else {
        abs_h
    };
    if w != expected_w || h != expected_h {
        return None;
    }
    let pixel_bytes = (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
    let xor_end = header_size.checked_add(pixel_bytes)?;
    let xor = slice.get(header_size..xor_end)?;

    let mut rgba = vec![0u8; pixel_bytes];
    let row_bytes = (w as usize) * 4;
    for y in 0..(h as usize) {
        let src_y = if top_down { y } else { (h as usize) - 1 - y };
        let src_row = &xor[src_y * row_bytes..(src_y + 1) * row_bytes];
        let dst_row = &mut rgba[y * row_bytes..(y + 1) * row_bytes];
        for x in 0..(w as usize) {
            let i = x * 4;
            dst_row[i] = src_row[i + 2]; // R
            dst_row[i + 1] = src_row[i + 1]; // G
            dst_row[i + 2] = src_row[i]; // B
            dst_row[i + 3] = src_row[i + 3]; // A
        }
    }
    Some((w, h, rgba))
}

/// Decode the embedded ICO layer closest to `preferred_px` (using the smallest DIB layer
/// `>= preferred_px`, or the largest available DIB layer when `preferred_px` exceeds 128).
pub fn decode_rgba_for_size(preferred_px: u32) -> Option<(u32, u32, Vec<u8>)> {
    let entries = parse_ico_directory(RUSTYTRACE_ICO_BYTES);
    let mut dibs: Vec<&IcoDirEntry> = entries
        .iter()
        .filter(|e| {
            RUSTYTRACE_ICO_BYTES
                .get(e.offset..e.offset + e.size)
                .is_some_and(|s| s.len() >= 40 && !s.starts_with(b"\x89PNG"))
        })
        .collect();
    if dibs.is_empty() {
        return None;
    }
    dibs.sort_by_key(|e| e.width);
    let chosen = dibs
        .iter()
        .copied()
        .find(|e| e.width >= preferred_px && e.height >= preferred_px)
        .unwrap_or_else(|| *dibs.last().unwrap());
    let slice = &RUSTYTRACE_ICO_BYTES[chosen.offset..chosen.offset + chosen.size];
    decode_dib32_to_rgba(slice, chosen.width, chosen.height)
}

/// Build an `egui::IconData` for `ViewportBuilder::with_icon(...)` (window titlebar, taskbar, Alt+Tab).
pub fn viewport_icon_data() -> Option<Arc<egui::IconData>> {
    let (width, height, rgba) = decode_rgba_for_size(128)?;
    Some(Arc::new(egui::IconData {
        rgba,
        width,
        height,
    }))
}

fn select_layer_size(physical_px: f32) -> u32 {
    let target = physical_px.ceil().clamp(16.0, 128.0) as u32;
    DIB_LAYER_SIZES
        .iter()
        .copied()
        .find(|&s| s >= target)
        .unwrap_or(128)
}

/// Retrieve (and lazily cache in `ctx`) the best pre-filtered RustyTrace logo texture for
/// the requested physical pixel size.
pub fn logo_texture_for_size(ctx: &egui::Context, physical_px: f32) -> Option<TextureHandle> {
    let layer = select_layer_size(physical_px);
    let cache_id = egui::Id::new(("rt_app_logo_tex", layer));
    if let Some(existing) = ctx.data(|d| d.get_temp::<TextureHandle>(cache_id)) {
        return Some(existing);
    }
    let (w, h, rgba) = decode_rgba_for_size(layer)?;
    let image = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
    let tex = ctx.load_texture(
        format!("rustytrace_logo_{layer}"),
        image,
        TextureOptions::LINEAR,
    );
    ctx.data_mut(|d| d.insert_temp(cache_id, tex.clone()));
    Some(tex)
}

/// Paint the RustyTrace logo centered inside `rect` with exact pre-filtered sharpness.
pub fn paint_logo(ui: &egui::Ui, rect: Rect) {
    let side = rect.width().min(rect.height()).max(1.0);
    let sq = Rect::from_center_size(rect.center(), Vec2::splat(side));
    let phys_px = side * ui.ctx().pixels_per_point();
    if let Some(tex) = logo_texture_for_size(ui.ctx(), phys_px) {
        ui.painter().image(
            tex.id(),
            sq,
            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
    } else {
        // Minimal fallback if texture creation ever fails.
        let r = side * 0.46;
        ui.painter().circle_filled(sq.center(), r, Color32::from_rgb(12, 16, 24));
        ui.painter().circle_stroke(
            sq.center(),
            r,
            egui::Stroke::new((side * 0.08).max(1.2), Color32::from_rgb(0, 224, 198)),
        );
    }
}

#[cfg(windows)]
pub mod win32 {
    use super::{parse_ico_directory, RUSTYTRACE_ICO_BYTES};
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateIconFromResourceEx, GetSystemMetrics, LoadImageW, SendMessageW, HICON, ICON_BIG,
        ICON_SMALL, IMAGE_ICON, LR_DEFAULTCOLOR, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON,
        WM_SETICON,
    };

    static APPLIED_HWND: AtomicIsize = AtomicIsize::new(0);
    static SMALL_ICON_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static BIG_ICON_HANDLE: AtomicIsize = AtomicIsize::new(0);

    /// Load a dedicated `HICON` of the requested size from the embedded Win32 `.exe` icon
    /// resource `#1`, falling back to `CreateIconFromResourceEx` on the embedded `.ico` bytes.
    /// The caller owns the returned `HICON` and should call `DestroyIcon` when done.
    pub unsafe fn load_icon(cx: i32, cy: i32) -> Option<HICON> {
        let cx = cx.max(16);
        let cy = cy.max(16);
        if let Ok(hinst) = GetModuleHandleW(None) {
            if let Ok(handle) = LoadImageW(
                Some(hinst.into()),
                PCWSTR(1usize as *const u16),
                IMAGE_ICON,
                cx,
                cy,
                LR_DEFAULTCOLOR,
            ) {
                let hicon = HICON(handle.0);
                if !hicon.is_invalid() {
                    return Some(hicon);
                }
            }
        }
        create_icon_from_embedded_ico(cx, cy)
    }

    unsafe fn create_icon_from_embedded_ico(cx: i32, cy: i32) -> Option<HICON> {
        let mut entries = parse_ico_directory(RUSTYTRACE_ICO_BYTES);
        if entries.is_empty() {
            return None;
        }
        entries.sort_by_key(|e| e.width);
        let want = cx.max(cy) as u32;
        let chosen = entries
            .iter()
            .find(|e| e.width >= want && e.height >= want)
            .unwrap_or_else(|| entries.last().unwrap());
        let slice = RUSTYTRACE_ICO_BYTES.get(chosen.offset..chosen.offset + chosen.size)?;
        CreateIconFromResourceEx(slice, true, 0x0003_0000, cx, cy, LR_DEFAULTCOLOR)
            .ok()
            .filter(|h| !h.is_invalid())
    }

    /// Load a DPI-matched small system-tray `HICON` (`SM_CXSMICON × SM_CYSMICON`).
    pub unsafe fn load_tray_icon() -> Option<HICON> {
        let cx = GetSystemMetrics(SM_CXSMICON).max(16);
        let cy = GetSystemMetrics(SM_CYSMICON).max(16);
        load_icon(cx, cy)
    }

    /// Assign crisp native `ICON_SMALL` (titlebar top-left) and `ICON_BIG` (taskbar / Alt+Tab)
    /// to the main application window once per `HWND`.
    pub unsafe fn apply_window_icons(hwnd: HWND) {
        let raw = hwnd.0 as isize;
        if raw == 0 || APPLIED_HWND.load(Ordering::Relaxed) == raw {
            return;
        }
        let sm_x = GetSystemMetrics(SM_CXSMICON).max(16);
        let sm_y = GetSystemMetrics(SM_CYSMICON).max(16);
        let lg_x = GetSystemMetrics(SM_CXICON).max(32);
        let lg_y = GetSystemMetrics(SM_CYICON).max(32);

        let sm = load_icon(sm_x, sm_y);
        let lg = load_icon(lg_x, lg_y);
        if sm.is_none() && lg.is_none() {
            return;
        }
        if let Some(h) = sm {
            let prev = SMALL_ICON_HANDLE.swap(h.0 as isize, Ordering::SeqCst);
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_SMALL as usize)),
                Some(LPARAM(h.0 as isize)),
            );
            if prev != 0 && prev != h.0 as isize {
                let _ = windows::Win32::UI::WindowsAndMessaging::DestroyIcon(HICON(
                    prev as *mut core::ffi::c_void,
                ));
            }
        }
        if let Some(h) = lg {
            let prev = BIG_ICON_HANDLE.swap(h.0 as isize, Ordering::SeqCst);
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_BIG as usize)),
                Some(LPARAM(h.0 as isize)),
            );
            if prev != 0 && prev != h.0 as isize {
                let _ = windows::Win32::UI::WindowsAndMessaging::DestroyIcon(HICON(
                    prev as *mut core::ffi::c_void,
                ));
            }
        }
        APPLIED_HWND.store(raw, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_ico_decodes_all_dib_layers() {
        let entries = parse_ico_directory(RUSTYTRACE_ICO_BYTES);
        assert_eq!(entries.len(), 7, "expected 7 icon resolutions (16..256)");
        for &sz in DIB_LAYER_SIZES {
            let (w, h, rgba) = decode_rgba_for_size(sz).expect("should decode DIB layer");
            assert_eq!((w, h), (sz, sz));
            assert_eq!(rgba.len(), (sz * sz * 4) as usize);
            // Center pixel must be opaque dark interior, corner transparent.
            let corner_alpha = rgba[3];
            let center_idx = (((sz / 2) * sz + (sz / 2)) * 4) as usize;
            let center_alpha = rgba[center_idx + 3];
            assert_eq!(corner_alpha, 0, "corner pixel at {sz}x{sz} should be transparent");
            assert!(center_alpha > 200, "center pixel at {sz}x{sz} should be opaque");
        }
        let vp = viewport_icon_data().expect("viewport icon data should succeed");
        assert_eq!((vp.width, vp.height), (128, 128));
        assert!(RUSTYTRACE_PNG_BYTES.starts_with(b"\x89PNG"));
    }

    #[test]
    fn layer_selection_picks_smallest_sufficient_size() {
        assert_eq!(select_layer_size(14.0), 16);
        assert_eq!(select_layer_size(16.0), 16);
        assert_eq!(select_layer_size(20.0), 24);
        assert_eq!(select_layer_size(26.0), 32);
        assert_eq!(select_layer_size(34.0), 48);
        assert_eq!(select_layer_size(52.0), 64);
        assert_eq!(select_layer_size(96.0), 128);
        assert_eq!(select_layer_size(300.0), 128);
    }
}
