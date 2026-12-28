//! H.264 with the operating system's encoder (hardware where there is one).
//! Output is Annex B, one access unit per frame, parameter sets before every
//! key frame, so a decoder can start at any key frame.
//!
//! macOS uses VideoToolbox and Windows uses Media Foundation (untested on real
//! Windows hardware). Elsewhere `Encoder::new` fails and the host sends JPEG.

/// One encoded picture.
pub struct Picture {
    pub data: Vec<u8>,
    pub keyframe: bool,
}

#[cfg(target_os = "macos")]
pub use mac::Encoder;
#[cfg(target_os = "windows")]
pub use windows_mf::Encoder;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub struct Encoder;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl Encoder {
    pub fn new(_width: u32, _height: u32, _bits_per_second: u32) -> Result<Self, String> {
        Err("No video encoder on this system yet.".into())
    }

    pub fn encode(&mut self, _rgba: &[u8]) -> Result<Picture, String> {
        Err("No video encoder on this system yet.".into())
    }
}

/// RGBA to NV12 (BT.601, studio range): a full-size brightness plane, then one
/// colour pair for each 2×2 block. `width` and `height` must be even.
#[cfg(any(test, target_os = "windows"))]
fn nv12(rgba: &[u8], width: usize, height: usize, out: &mut Vec<u8>) {
    out.clear();
    out.resize(width * height * 3 / 2, 0);
    let (luma, chroma) = out.split_at_mut(width * height);
    for (y, pixel) in luma.iter_mut().zip(rgba.chunks_exact(4)) {
        let [r, g, b] = [0, 1, 2].map(|i| i32::from(pixel[i]));
        *y = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
    }
    let row = width * 4;
    for (line, pairs) in chroma.chunks_exact_mut(width).enumerate() {
        for (column, pair) in pairs.chunks_exact_mut(2).enumerate() {
            let at = line * 2 * row + column * 8;
            let [r, g, b] = [0, 1, 2].map(|i| {
                [at, at + 4, at + row, at + row + 4]
                    .iter()
                    .map(|&p| i32::from(rgba[p + i]))
                    .sum::<i32>()
                    / 4
            });
            pair[0] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128) as u8;
            pair[1] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128) as u8;
        }
    }
}

/// Media Foundation's software H.264 encoder. Compiles for Windows; it has not
/// been run on a Windows machine.
#[cfg(target_os = "windows")]
mod windows_mf {
    use std::mem::ManuallyDrop;

    use windows::core::Result as Windows;
    use windows::Win32::Media::MediaFoundation::*;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
    };

    use super::{nv12, Picture};

    const FPS: u32 = 30;
    /// 100-nanosecond units, as Media Foundation counts time.
    const FRAME_TIME: i64 = 10_000_000 / FPS as i64;

    pub struct Encoder {
        transform: IMFTransform,
        width: usize,
        height: usize,
        count: i64,
        planes: Vec<u8>,
        /// Parameter sets, for key frames that arrive without them.
        header: Vec<u8>,
        output_size: u32,
    }

    fn text(error: windows::core::Error) -> String {
        format!("video encoder: {error}")
    }

    fn pair(high: u32, low: u32) -> u64 {
        u64::from(high) << 32 | u64::from(low)
    }

    unsafe fn video_type(
        format: &windows::core::GUID,
        width: u32,
        height: u32,
    ) -> Windows<IMFMediaType> {
        let kind = MFCreateMediaType()?;
        kind.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        kind.SetGUID(&MF_MT_SUBTYPE, format)?;
        kind.SetUINT64(&MF_MT_FRAME_SIZE, pair(width, height))?;
        kind.SetUINT64(&MF_MT_FRAME_RATE, pair(FPS, 1))?;
        kind.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
        Ok(kind)
    }

    unsafe fn create(
        width: u32,
        height: u32,
        bit_rate: u32,
    ) -> Windows<(IMFTransform, Vec<u8>, u32)> {
        // Already initialised on this thread is fine.
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        MFStartup(MF_VERSION, MFSTARTUP_LITE)?;
        let transform: IMFTransform =
            CoCreateInstance(&CLSID_MSH264EncoderMFT, None, CLSCTX_INPROC_SERVER)?;
        // One picture in, one picture out.
        transform.GetAttributes()?.SetUINT32(&MF_LOW_LATENCY, 1)?;

        let output = video_type(&MFVideoFormat_H264, width, height)?;
        output.SetUINT32(&MF_MT_AVG_BITRATE, bit_rate)?;
        output.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Main.0 as u32)?;
        transform.SetOutputType(0, &output, 0)?;
        let input = video_type(&MFVideoFormat_NV12, width, height)?;
        transform.SetInputType(0, &input, 0)?;
        transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
        transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;

        let current = transform.GetOutputCurrentType(0)?;
        let mut header = Vec::new();
        if let Ok(size) = current.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) {
            header.resize(size as usize, 0);
            current.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut header, None)?;
        }
        let size = transform
            .GetOutputStreamInfo(0)?
            .cbSize
            .max(width * height * 2);
        Ok((transform, header, size))
    }

    unsafe fn sample(data: &[u8], size: u32) -> Windows<IMFSample> {
        let buffer = MFCreateMemoryBuffer(size)?;
        if !data.is_empty() {
            let mut target = std::ptr::null_mut();
            buffer.Lock(&mut target, None, None)?;
            std::ptr::copy_nonoverlapping(data.as_ptr(), target, data.len());
            buffer.Unlock()?;
            buffer.SetCurrentLength(data.len() as u32)?;
        }
        let sample = MFCreateSample()?;
        sample.AddBuffer(&buffer)?;
        Ok(sample)
    }

    unsafe fn bytes(sample: &IMFSample) -> Windows<Vec<u8>> {
        let buffer = sample.ConvertToContiguousBuffer()?;
        let (mut start, mut length) = (std::ptr::null_mut(), 0u32);
        buffer.Lock(&mut start, None, Some(&mut length))?;
        let data = std::slice::from_raw_parts(start, length as usize).to_vec();
        buffer.Unlock()?;
        Ok(data)
    }

    /// Whether an Annex B stream holds a NAL unit of this type.
    fn has_unit(data: &[u8], unit: u8) -> bool {
        data.windows(4)
            .any(|w| w[..3] == [0, 0, 1] && w[3] & 0x1f == unit)
    }

    impl Encoder {
        /// `width` and `height` must be even.
        pub fn new(width: u32, height: u32, bits_per_second: u32) -> Result<Self, String> {
            let (transform, header, output_size) =
                unsafe { create(width, height, bits_per_second) }.map_err(text)?;
            Ok(Self {
                transform,
                width: width as usize,
                height: height as usize,
                count: 0,
                planes: Vec::new(),
                header,
                output_size,
            })
        }

        unsafe fn feed(&mut self) -> Windows<()> {
            let input = sample(&self.planes, self.planes.len() as u32)?;
            input.SetSampleTime(self.count * FRAME_TIME)?;
            input.SetSampleDuration(FRAME_TIME)?;
            self.count += 1;
            self.transform.ProcessInput(0, &input, 0)
        }

        /// `None` if the encoder wants more input before it gives a picture.
        unsafe fn take(&mut self) -> Windows<Option<Vec<u8>>> {
            let mut output = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: ManuallyDrop::new(Some(sample(&[], self.output_size)?)),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            }];
            let mut status = 0;
            let result = self.transform.ProcessOutput(0, &mut output, &mut status);
            let produced = ManuallyDrop::take(&mut output[0].pSample);
            drop(ManuallyDrop::take(&mut output[0].pEvents));
            match result {
                Ok(()) => produced.as_ref().map(|s| bytes(s)).transpose(),
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(None),
                Err(e) => Err(e),
            }
        }

        pub fn encode(&mut self, rgba: &[u8]) -> Result<Picture, String> {
            if rgba.len() != self.width * self.height * 4 {
                return Err("video encoder: wrong picture size".into());
            }
            let mut planes = std::mem::take(&mut self.planes);
            nv12(rgba, self.width, self.height, &mut planes);
            self.planes = planes;
            for _ in 0..8 {
                let data = unsafe { self.feed().and_then(|()| self.take()) }.map_err(text)?;
                if let Some(mut data) = data {
                    let keyframe = has_unit(&data, 5);
                    if keyframe && !has_unit(&data, 7) {
                        data.splice(..0, self.header.iter().copied());
                    }
                    return Ok(Picture { data, keyframe });
                }
            }
            Err("video encoder: no output".into())
        }
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::c_void;
    use std::ptr::{self, NonNull};
    use std::sync::Mutex;

    use objc2_core_foundation::{
        kCFBooleanFalse, kCFBooleanTrue, CFDictionary, CFNumber, CFRetained, CFType,
    };
    use objc2_core_media::{
        CMSampleBuffer, CMTime, CMVideoFormatDescriptionGetH264ParameterSetAtIndex,
    };
    use objc2_core_video::{
        CVPixelBuffer, CVPixelBufferCreate, CVPixelBufferGetBaseAddress,
        CVPixelBufferGetBytesPerRow, CVPixelBufferLockBaseAddress, CVPixelBufferLockFlags,
        CVPixelBufferUnlockBaseAddress,
    };
    use objc2_video_toolbox::*;

    use super::Picture;

    const H264: u32 = u32::from_be_bytes(*b"avc1");
    const BGRA: u32 = u32::from_be_bytes(*b"BGRA");
    const START: [u8; 4] = [0, 0, 0, 1];
    const FPS: i32 = 30;

    type Output = Mutex<Option<Result<Picture, String>>>;

    pub struct Encoder {
        session: CFRetained<VTCompressionSession>,
        /// Written by the encoder's callback. Boxed so its address is stable.
        output: Box<Output>,
        width: usize,
        height: usize,
        count: i64,
    }

    fn check(status: i32, what: &str) -> Result<(), String> {
        (status == 0)
            .then_some(())
            .ok_or_else(|| format!("video encoder: {what} failed ({status})"))
    }

    /// Append the NAL units of a length-prefixed buffer with start codes.
    fn to_annex_b(mut avcc: &[u8], out: &mut Vec<u8>) -> bool {
        let mut keyframe = false;
        while avcc.len() > 4 {
            let length = u32::from_be_bytes(avcc[..4].try_into().expect("4 bytes")) as usize;
            let Some(nal) = avcc.get(4..4 + length) else {
                break;
            };
            keyframe |= nal.first().is_some_and(|b| b & 0x1f == 5);
            out.extend_from_slice(&START);
            out.extend_from_slice(nal);
            avcc = &avcc[4 + length..];
        }
        keyframe
    }

    /// The bytes of one encoded sample, with parameter sets for key frames.
    unsafe fn read(sample: &CMSampleBuffer) -> Result<Picture, String> {
        let block = sample.data_buffer().ok_or("video encoder: empty sample")?;
        let mut avcc = vec![0u8; block.data_length()];
        let target = NonNull::new(avcc.as_mut_ptr().cast::<c_void>()).ok_or("no buffer")?;
        check(
            block.copy_data_bytes(0, avcc.len(), target),
            "reading output",
        )?;
        let mut frame = Vec::with_capacity(avcc.len() + 64);
        let keyframe = to_annex_b(&avcc, &mut frame);
        if !keyframe {
            return Ok(Picture {
                data: frame,
                keyframe,
            });
        }
        let format = sample
            .format_description()
            .ok_or("video encoder: no format")?;
        let mut data = Vec::with_capacity(frame.len() + 64);
        for index in 0..2 {
            let mut set: *const u8 = ptr::null();
            let mut size = 0usize;
            check(
                CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                    &format,
                    index,
                    &mut set,
                    &mut size,
                    ptr::null_mut(),
                    ptr::null_mut(),
                ),
                "reading parameters",
            )?;
            data.extend_from_slice(&START);
            data.extend_from_slice(std::slice::from_raw_parts(set, size));
        }
        data.extend_from_slice(&frame);
        Ok(Picture { data, keyframe })
    }

    unsafe extern "C-unwind" fn encoded(
        output: *mut c_void,
        _frame: *mut c_void,
        status: i32,
        _flags: VTEncodeInfoFlags,
        sample: *mut CMSampleBuffer,
    ) {
        let output = &*(output as *const Output);
        let result = match NonNull::new(sample) {
            Some(sample) if status == 0 => read(sample.as_ref()),
            _ => Err(format!("video encoder: a frame failed ({status})")),
        };
        if let Ok(mut slot) = output.lock() {
            *slot = Some(result);
        }
    }

    impl Encoder {
        /// `width` and `height` must be even.
        pub fn new(width: u32, height: u32, bits_per_second: u32) -> Result<Self, String> {
            let output: Box<Output> = Box::default();
            let mut raw: *mut VTCompressionSession = ptr::null_mut();
            unsafe {
                // Low-latency mode: the stream tells decoders not to hold pictures
                // back. Without it the web view delays output by several frames.
                let on = kCFBooleanTrue.ok_or("video encoder: no boolean")?;
                let specification = CFDictionary::from_slices(
                    &[kVTVideoEncoderSpecification_EnableLowLatencyRateControl],
                    &[on],
                );
                check(
                    VTCompressionSession::create(
                        None,
                        width as i32,
                        height as i32,
                        H264,
                        Some(specification.as_opaque()),
                        None,
                        None,
                        Some(encoded),
                        (&*output as *const Output).cast_mut().cast(),
                        NonNull::from(&mut raw),
                    ),
                    "starting",
                )?;
                let session =
                    CFRetained::from_raw(NonNull::new(raw).ok_or("video encoder: no session")?);
                let set = |key, value: Option<&CFType>| VTSessionSetProperty(&session, key, value);
                let yes = kCFBooleanTrue.map(|b| b.as_ref());
                let no = kCFBooleanFalse.map(|b| b.as_ref());
                set(kVTCompressionPropertyKey_RealTime, yes);
                // No B-frames: every picture can be shown as it arrives.
                set(kVTCompressionPropertyKey_AllowFrameReordering, no);
                set(
                    kVTCompressionPropertyKey_ProfileLevel,
                    Some(kVTProfileLevel_H264_Main_AutoLevel.as_ref()),
                );
                let rate = CFNumber::new_i32(bits_per_second as i32);
                set(
                    kVTCompressionPropertyKey_AverageBitRate,
                    Some(rate.as_ref()),
                );
                let fps = CFNumber::new_i32(FPS);
                set(
                    kVTCompressionPropertyKey_ExpectedFrameRate,
                    Some(fps.as_ref()),
                );
                // The stream is reliable, so key frames are rarely needed.
                let interval = CFNumber::new_i32(FPS * 60);
                set(
                    kVTCompressionPropertyKey_MaxKeyFrameInterval,
                    Some(interval.as_ref()),
                );
                Ok(Self {
                    session,
                    output,
                    width: width as usize,
                    height: height as usize,
                    count: 0,
                })
            }
        }

        fn pixels(&self, rgba: &[u8]) -> Result<CFRetained<CVPixelBuffer>, String> {
            if rgba.len() != self.width * self.height * 4 {
                return Err("video encoder: wrong picture size".into());
            }
            let mut raw: *mut CVPixelBuffer = ptr::null_mut();
            unsafe {
                check(
                    CVPixelBufferCreate(
                        None,
                        self.width,
                        self.height,
                        BGRA,
                        None,
                        NonNull::from(&mut raw),
                    ),
                    "allocating",
                )?;
                let buffer =
                    CFRetained::from_raw(NonNull::new(raw).ok_or("video encoder: no buffer")?);
                check(
                    CVPixelBufferLockBaseAddress(&buffer, CVPixelBufferLockFlags(0)),
                    "locking",
                )?;
                let base = CVPixelBufferGetBaseAddress(&buffer).cast::<u8>();
                let stride = CVPixelBufferGetBytesPerRow(&buffer);
                for (y, row) in rgba.chunks_exact(self.width * 4).enumerate() {
                    let line = std::slice::from_raw_parts_mut(base.add(y * stride), row.len());
                    for (to, from) in line.chunks_exact_mut(4).zip(row.chunks_exact(4)) {
                        to.copy_from_slice(&[from[2], from[1], from[0], from[3]]);
                    }
                }
                CVPixelBufferUnlockBaseAddress(&buffer, CVPixelBufferLockFlags(0));
                Ok(buffer)
            }
        }

        pub fn encode(&mut self, rgba: &[u8]) -> Result<Picture, String> {
            let buffer = self.pixels(rgba)?;
            unsafe {
                let time = CMTime::new(self.count, FPS);
                self.count += 1;
                check(
                    self.session.encode_frame(
                        &buffer,
                        time,
                        CMTime::new(1, FPS),
                        None,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    ),
                    "encoding",
                )?;
                // Wait for this frame, so there is never a queue of old ones.
                check(self.session.complete_frames(time), "finishing")?;
            }
            self.output
                .lock()
                .map_err(|e| e.to_string())?
                .take()
                .unwrap_or_else(|| Err("video encoder: no output".into()))
        }
    }

    impl Drop for Encoder {
        fn drop(&mut self) {
            // No callback may run once `output` is freed.
            unsafe { self.session.invalidate() }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn picture(width: usize, height: usize, step: usize) -> Vec<u8> {
        let mut pixels = [30u8, 34, 44, 255].repeat(width * height);
        for y in 100..200 {
            for x in step * 8..step * 8 + 80 {
                pixels[(y * width + x) * 4..][..3].copy_from_slice(&[240, 160, 20]);
            }
        }
        pixels
    }

    #[test]
    fn encodes_a_stream_another_decoder_can_read() {
        let (width, height) = (960, 540);
        let mut encoder = Encoder::new(width, height, 4_000_000).unwrap();
        let mut stream = Vec::new();
        for i in 0..30 {
            let out = encoder
                .encode(&picture(width as usize, height as usize, i))
                .unwrap();
            assert_eq!(out.keyframe, i == 0, "frame {i}");
            assert_eq!(&out.data[..4], &[0, 0, 0, 1]);
            if i == 0 {
                assert_eq!(out.data[4] & 0x1f, 7, "parameter sets come first");
            }
            stream.extend_from_slice(&out.data);
        }
        assert!(
            stream.len() < 200_000,
            "{} bytes for 30 frames",
            stream.len()
        );

        // Check with an independent decoder when one is installed.
        let file = std::env::temp_dir().join(format!("video-test-{}.h264", std::process::id()));
        std::fs::write(&file, &stream).unwrap();
        if let Ok(keep) = std::env::var("VIDEO_DUMP") {
            std::fs::write(keep, &stream).unwrap();
        }
        let probe = std::process::Command::new("ffprobe")
            .args(["-v", "error", "-count_frames", "-show_entries"])
            .args(["stream=width,height,nb_read_frames", "-of", "csv=p=0"])
            .arg(&file)
            .output();
        if let Ok(probe) = probe {
            let text = String::from_utf8_lossy(&probe.stdout);
            assert_eq!(text.trim(), "960,540,30", "{:?}", probe.stderr);
        }
        let _ = std::fs::remove_file(&file);
    }
}

#[cfg(test)]
mod colour_tests {
    #[test]
    fn colours_convert_to_nv12() {
        let mut out = Vec::new();
        for (rgb, expected) in [
            ([0, 0, 0], [16, 128, 128]),
            ([255, 255, 255], [235, 128, 128]),
            ([255, 0, 0], [82, 90, 240]),
        ] {
            let pixels = [rgb[0], rgb[1], rgb[2], 255].repeat(4);
            super::nv12(&pixels, 2, 2, &mut out);
            assert_eq!(out, [[expected[0]; 4].as_slice(), &expected[1..]].concat());
        }
    }
}
