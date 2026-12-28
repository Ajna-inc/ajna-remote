//! JPEG encoding of RGBA frames with `jpeg-encoder`, used when the viewer or
//! this computer has no H.264 (see `video`).
//!
//! The encoder reads RGBA directly, so nothing is copied to RGB first.

use jpeg_encoder::{ColorType, Encoder};

/// Encode a tightly-packed RGBA8 buffer (`width*height*4` bytes) as JPEG.
pub fn encode_jpeg(width: u32, height: u32, rgba: &[u8], quality: u8) -> Result<Vec<u8>, String> {
    let expected = (width as usize) * (height as usize) * 4;
    if rgba.len() != expected {
        return Err(format!(
            "rgba buffer len {} != expected {} for {width}x{height}",
            rgba.len(),
            expected
        ));
    }

    let mut out = Vec::new();
    Encoder::new(&mut out, quality)
        .encode(rgba, width as u16, height as u16, ColorType::Rgba)
        .map_err(|e| format!("jpeg encode failed: {e}"))?;
    Ok(out)
}
