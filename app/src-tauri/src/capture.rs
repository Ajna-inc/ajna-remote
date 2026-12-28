//! Screen capture with `xcap`, one picture at a time (Windows Graphics Capture,
//! ScreenCaptureKit on macOS, PipeWire on Linux).
//!
//! `capture_image()` blocks, so call it from a blocking thread
//! (`tokio::task::spawn_blocking`), never from an async worker.

#[cfg(desktop)]
use xcap::Monitor;

/// Which source pixels make up each target pixel along one side, with weights
/// that add up to `from` for every target pixel.
fn spans(from: u32, to: u32) -> Vec<(usize, Vec<u32>)> {
    let (from, to) = (u64::from(from), u64::from(to));
    (0..to)
        .map(|t| {
            // In units of 1/to of a source pixel.
            let (start, end) = (t * from, (t + 1) * from);
            let first = start / to;
            let weights = (first..end.div_ceil(to))
                .map(|i| (end.min((i + 1) * to) - start.max(i * to)) as u32)
                .collect();
            (first as usize, weights)
        })
        .collect()
}

/// Shrink by averaging the area each new pixel covers (RGBA in, RGBA out), so
/// any ratio works and thin lines and text do not drop out. Bands of rows are
/// done side by side, so a large screen does not cost a frame's time.
fn downscale_rgba(rgba: &[u8], w: u32, h: u32, nw: u32, nh: u32) -> Vec<u8> {
    let (columns, rows) = (spans(w, nw), spans(h, nh));
    let width = nw as usize * 4;
    let mut out = vec![0u8; width * nh as usize];
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let band = (nh as usize).div_ceil(threads).max(1);
    std::thread::scope(|scope| {
        for (out, rows) in out.chunks_mut(width * band).zip(rows.chunks(band)) {
            let columns = &columns;
            scope.spawn(move || shrink_rows(rgba, (w, h), columns, rows, out));
        }
    });
    out
}

/// One source pixel's place and weights along a side.
type Span = (usize, Vec<u32>);

fn shrink_rows(rgba: &[u8], (w, h): (u32, u32), columns: &[Span], rows: &[Span], out: &mut [u8]) {
    let (stride, width) = (w as usize * 4, columns.len() * 4);
    // Rounded-up reciprocal, to divide by `w` with a multiply.
    let over_w = (1u64 << 32).div_ceil(u64::from(w));
    // The last source row shrunk sideways, in sixteenths; neighbours share it.
    let mut line = vec![0u16; width];
    let mut line_of = usize::MAX;
    let mut sum = vec![0u32; width];
    for ((first, weights), out) in rows.iter().zip(out.chunks_exact_mut(width)) {
        sum.fill(0);
        for (i, &weight) in weights.iter().enumerate() {
            let source = first + i;
            if source != line_of {
                let row = &rgba[source * stride..][..stride];
                for (pixel, (left, across)) in line.chunks_exact_mut(4).zip(columns) {
                    let mut total = [0u32; 4];
                    for (p, &a) in row[left * 4..].chunks_exact(4).zip(across) {
                        for c in 0..4 {
                            total[c] += a * u32::from(p[c]);
                        }
                    }
                    for c in 0..4 {
                        pixel[c] = ((u64::from(total[c] * 16 + w / 2) * over_w) >> 32) as u16;
                    }
                }
                line_of = source;
            }
            for (s, &v) in sum.iter_mut().zip(&line) {
                *s += weight * u32::from(v);
            }
        }
        for (o, &s) in out.iter_mut().zip(&sum) {
            *o = ((s + 8 * h) / (16 * h)) as u8;
        }
    }
}

/// Where the mouse pointer is, in the same coordinates as the monitors.
#[cfg(target_os = "macos")]
fn pointer() -> Option<(f64, f64)> {
    #[repr(C)]
    struct Point {
        x: f64,
        y: f64,
    }
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventCreate(source: *const std::ffi::c_void) -> *const std::ffi::c_void;
        fn CGEventGetLocation(event: *const std::ffi::c_void) -> Point;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(object: *const std::ffi::c_void);
    }
    // SAFETY: an empty event only reports the pointer; it is checked for null,
    // never posted, and released once.
    unsafe {
        let event = CGEventCreate(std::ptr::null());
        if event.is_null() {
            return None;
        }
        let at = CGEventGetLocation(event);
        CFRelease(event);
        Some((at.x, at.y))
    }
}

#[cfg(target_os = "windows")]
fn pointer() -> Option<(f64, f64)> {
    let mut at = windows::Win32::Foundation::POINT::default();
    // SAFETY: writes one POINT that we own.
    unsafe { windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut at) }.ok()?;
    Some((f64::from(at.x), f64::from(at.y)))
}

/// Other systems: the pointer is not drawn.
#[cfg(all(desktop, not(any(target_os = "macos", target_os = "windows"))))]
fn pointer() -> Option<(f64, f64)> {
    None
}

/// An arrow with its tip at the top left: `#` outline, `o` fill.
const ARROW: [&[u8]; 17] = [
    b"#",
    b"##",
    b"#o#",
    b"#oo#",
    b"#ooo#",
    b"#oooo#",
    b"#ooooo#",
    b"#oooooo#",
    b"#ooooooo#",
    b"#oooooooo#",
    b"#ooooo#####",
    b"#oo#oo#",
    b"#o# #oo#",
    b"##  #oo#",
    b"#    #oo#",
    b"     #oo#",
    b"      ##",
];

/// Draw the pointer with its tip at (`x`, `y`), `scale` pixels per point.
fn draw_pointer(pixels: &mut [u8], w: u32, h: u32, (x, y): (u32, u32), scale: f32) {
    let scale = scale.clamp(1.0, 4.0);
    let tall = (ARROW.len() as f32 * scale) as u32;
    for dy in 0..tall.min(h.saturating_sub(y)) {
        let Some(row) = ARROW.get((dy as f32 / scale) as usize) else {
            continue;
        };
        let wide = (row.len() as f32 * scale) as u32;
        for dx in 0..wide.min(w.saturating_sub(x)) {
            let shade = match row.get((dx as f32 / scale) as usize) {
                Some(b'#') => 0,
                Some(b'o') => 255,
                _ => continue,
            };
            let i = ((y + dy) * w + x + dx) as usize * 4;
            pixels[i..i + 3].fill(shade);
        }
    }
}

/// Result of a change-aware capture.
pub enum Capture {
    /// Screen identical to the previous frame — nothing to send.
    Unchanged,
    Changed {
        hash: u64,
        w: u32,
        h: u32,
        /// RGBA, tightly packed.
        pixels: Vec<u8>,
    },
}

/// Fast content hash over **every** byte of the frame, consumed 8 bytes (two
/// pixels) at a time. Covering all channels is not optional: a stride that only
/// sampled one channel would report "unchanged" for any change confined to the
/// others — e.g. a blue progress bar filling on a black background leaves every
/// R byte at 0 — and since a static screen sends nothing, the viewer would sit
/// on a stale frame indefinitely. Reading u64 chunks makes this both correct and
/// faster than a per-pixel stride.
fn frame_hash(rgba: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a offset
    let mut chunks = rgba.chunks_exact(8);
    for c in &mut chunks {
        h ^= u64::from_le_bytes(c.try_into().expect("chunks_exact(8) yields 8 bytes"));
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    for &b in chunks.remainder() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h ^= rgba.len() as u64;
    h
}

/// Shrink, keeping the shape, until the longer edge fits `max_edge`.
pub fn fit(rgba: Vec<u8>, w: u32, h: u32, max_edge: u32) -> (u32, u32, Vec<u8>) {
    let (long, max) = (u64::from(w.max(h)), u64::from(max_edge.max(1)));
    if long <= max {
        return (w, h, rgba);
    }
    let side = |s: u32| ((u64::from(s) * max + long / 2) / long).max(1) as u32;
    let (nw, nh) = (side(w), side(h));
    (nw, nh, downscale_rgba(&rgba, w, h, nw, nh))
}

/// Capture a frame, but skip encoding/sending if it's identical to `prev_hash`.
/// This is a lightweight "dirty screen" check: while the screen is static
/// (typing pauses, reading), nothing is sent, so a change frame gets the whole
/// link and shows up immediately.
#[cfg(desktop)]
pub fn capture_frame(monitor: &Monitor, max_edge: u32, prev_hash: u64) -> Result<Capture, String> {
    let img = monitor
        .capture_image()
        .map_err(|e| format!("capture failed: {e}"))?;
    let (w, h) = (img.width(), img.height());
    let rgba = img.into_raw();

    // The capture leaves the pointer out. Where it is, as a part of the screen.
    let area = (|| {
        let (x, y) = (monitor.x().ok()?, monitor.y().ok()?);
        Some((x, y, monitor.width().ok()?, monitor.height().ok()?))
    })();
    let at = area.zip(pointer()).and_then(|((x, y, mw, mh), (px, py))| {
        let fx = (px - f64::from(x)) / f64::from(mw.max(1));
        let fy = (py - f64::from(y)) / f64::from(mh.max(1));
        ((0.0..1.0).contains(&fx) && (0.0..1.0).contains(&fy)).then_some((fx, fy, mw))
    });
    let tip = at.map(|(fx, fy, _)| ((fx * f64::from(w)) as u32, (fy * f64::from(h)) as u32));

    // A change of size or pointer must send a new frame even if nothing else did.
    let moved = tip.map_or(0, |(x, y)| {
        (u64::from(x) << 32 | u64::from(y) | 1 << 63).wrapping_mul(0x100_0000_01b3)
    });
    let hash = frame_hash(&rgba) ^ u64::from(max_edge) ^ moved;
    if hash == prev_hash {
        return Ok(Capture::Unchanged);
    }

    let (w, h, mut pixels) = fit(rgba, w, h, max_edge);
    if let Some((fx, fy, points)) = at {
        let tip = ((fx * f64::from(w)) as u32, (fy * f64::from(h)) as u32);
        draw_pointer(&mut pixels, w, h, tip, w as f32 / points.max(1) as f32);
    }
    Ok(Capture::Changed { hash, w, h, pixels })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: a change confined to one channel must still register. The old
    /// R-only hash reported these frames as identical, so they were never sent.
    #[test]
    fn hash_detects_change_in_any_channel() {
        let black = [0u8, 0, 0, 255].repeat(64);
        for (name, px) in [
            ("red", [255u8, 0, 0, 255]),
            ("green", [0, 255, 0, 255]),
            ("blue", [0, 0, 255, 255]),
        ] {
            let changed = px.repeat(64);
            assert_ne!(
                frame_hash(&black),
                frame_hash(&changed),
                "{name}-only change must be detected"
            );
        }
    }

    #[test]
    fn hash_is_stable_for_identical_frames() {
        let a = [12u8, 34, 56, 255].repeat(64);
        let b = a.clone();
        assert_eq!(frame_hash(&a), frame_hash(&b));
    }

    /// A single pixel changing in one channel, mid-buffer, must move the hash.
    #[test]
    fn hash_detects_single_pixel_change() {
        let base = [10u8, 20, 30, 255].repeat(1000);
        let mut one = base.clone();
        one[501 * 4 + 2] = 31; // one pixel's blue byte
        assert_ne!(frame_hash(&base), frame_hash(&one));
    }

    #[test]
    fn fit_shrinks_only_what_is_too_big() {
        let size = |w: u32, h: u32, max| {
            let (w, h, pixels) = fit(vec![0; (w * h * 4) as usize], w, h, max);
            assert_eq!(pixels.len(), (w * h * 4) as usize);
            (w, h)
        };
        assert_eq!(size(1920, 1080, 1920), (1920, 1080));
        assert_eq!(size(3840, 2160, 1920), (1920, 1080));
        assert_eq!(size(108, 192, 100), (56, 100));
        // "Balanced" on a 1440p screen must not fall to 720p.
        assert_eq!(size(2560, 1440, 1920), (1920, 1080));
    }

    #[test]
    fn shrinking_averages_instead_of_skipping() {
        // One-pixel black and white stripes become grey, not all one colour.
        let stripes: Vec<u8> = (0..8 * 8)
            .flat_map(|i| {
                let v = if i % 2 == 0 { 0 } else { 255 };
                [v, v, v, 255]
            })
            .collect();
        let (w, h, out) = fit(stripes, 8, 8, 4);
        assert_eq!((w, h), (4, 4));
        assert!(out.chunks_exact(4).all(|p| p == [128, 128, 128, 255]));
        // A flat colour stays exactly that colour at an awkward ratio.
        let flat = [200u8, 100, 50, 255].repeat(97 * 61);
        let (_, _, out) = fit(flat, 97, 61, 40);
        assert!(out.chunks_exact(4).all(|p| p == [200, 100, 50, 255]));
    }

    #[test]
    fn the_pointer_is_drawn_and_clipped_at_the_edges() {
        let mut pixels = vec![100u8; 40 * 40 * 4];
        draw_pointer(&mut pixels, 40, 40, (10, 10), 1.0);
        let at = |p: &[u8], x: usize, y: usize| p[(y * 40 + x) * 4];
        assert_eq!(at(&pixels, 10, 10), 0, "outline at the tip");
        assert_eq!(at(&pixels, 11, 12), 255, "fill");
        assert_eq!(at(&pixels, 9, 10), 100);
        draw_pointer(&mut pixels, 40, 40, (39, 39), 4.0);
        assert_eq!(at(&pixels, 39, 39), 0);
    }
}
