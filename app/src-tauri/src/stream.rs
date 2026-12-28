//! The host's picture pipeline: capture, encode, hand to the network.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::Sender;

use crate::capture::Capture;
use crate::desktop::Desktop;
use crate::encode;
use crate::protocol::{H264, KEYFRAME};
use crate::video;

const TARGET_FPS: u64 = 30;
/// Longest picture edge, JPEG quality and H.264 bit rate for fastest, balanced
/// and sharpest.
const QUALITY: [(u32, u8, u32); 3] = [
    (1280, 45, 1_500_000),
    (1920, 70, 5_000_000),
    (3840, 90, 14_000_000),
];
/// What a slow link takes off the chosen quality, a step at a time: picture
/// edge and bit rate in percent, and JPEG quality points.
const STEPS: [(u32, u8, u32); 4] = [(100, 0, 100), (100, 15, 60), (75, 25, 35), (50, 30, 20)];
const MIN_EDGE: u32 = 640;
const MIN_JPEG: u8 = 25;
const MIN_BIT_RATE: u32 = 400_000;

/// The settings actually used: the chosen ones, lowered for a slow link.
fn lowered(chosen: u8, step: usize) -> (u32, u8, u32) {
    let (edge, jpeg, rate) = QUALITY[usize::from(chosen).min(2)];
    let (edge_part, jpeg_less, rate_part) = STEPS[step.min(STEPS.len() - 1)];
    (
        (edge * edge_part / 100).max(MIN_EDGE),
        jpeg.saturating_sub(jpeg_less).max(MIN_JPEG),
        (rate / 100 * rate_part).max(MIN_BIT_RATE),
    )
}

/// How quickly the picture follows the link.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// How long the link is watched before judging it.
    pub window: Duration,
    /// How long it has to be clear before quality goes up again. Doubles each
    /// time going up turns out to be too much, up to 16 times.
    pub calm: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(2),
            calm: Duration::from_secs(10),
        }
    }
}

/// Watches how much of the time the next picture has to wait for the network.
/// Waiting more than half the time lowers quality; hardly waiting for long
/// enough raises it. In between nothing changes.
pub struct Adapt {
    pace: Pace,
    step: usize,
    since: Instant,
    waited: Duration,
    calm_since: Option<Instant>,
    calm_needed: Duration,
    raised: Option<Instant>,
}

impl Adapt {
    pub fn new(pace: Pace, now: Instant) -> Self {
        Self {
            pace,
            step: 0,
            since: now,
            waited: Duration::ZERO,
            calm_since: None,
            calm_needed: pace.calm,
            raised: None,
        }
    }

    /// 0 is the chosen quality; each step is lower.
    pub fn step(&self) -> usize {
        self.step
    }

    /// Count time spent waiting for the network. True when the step changed.
    pub fn observe(&mut self, waited: Duration, now: Instant) -> bool {
        self.waited += waited;
        let watched = now.saturating_duration_since(self.since);
        if watched < self.pace.window {
            return false;
        }
        let busy = self.waited.as_secs_f64() / watched.as_secs_f64();
        let started = self.since;
        (self.since, self.waited) = (now, Duration::ZERO);
        if busy > 0.5 {
            self.calm_since = None;
            // The last step up was too much: wait longer before the next.
            if self
                .raised
                .take()
                .is_some_and(|at| now.duration_since(at) < self.pace.calm * 2)
            {
                self.calm_needed = (self.calm_needed * 2).min(self.pace.calm * 16);
            }
            if self.step + 1 < STEPS.len() {
                self.step += 1;
                return true;
            }
        } else if busy < 0.1 && self.step > 0 {
            let calm_since = *self.calm_since.get_or_insert(started);
            if now.duration_since(calm_since) >= self.calm_needed {
                self.step -= 1;
                self.calm_since = None;
                self.raised = Some(now);
                return true;
            }
        } else {
            self.calm_since = None;
        }
        false
    }
}
/// Extra video frames after the screen stops changing, so it sharpens up.
const SETTLE_FRAMES: u8 = 4;

/// What the viewer has asked for; read by the pipeline as it runs.
pub struct Wanted {
    screen: AtomicUsize,
    quality: AtomicU8,
    h264: AtomicBool,
}

impl Default for Wanted {
    fn default() -> Self {
        Self {
            screen: AtomicUsize::new(0),
            quality: AtomicU8::new(1),
            h264: AtomicBool::new(false),
        }
    }
}

impl Wanted {
    pub fn screen(&self) -> usize {
        self.screen.load(Ordering::Relaxed)
    }
    pub fn set_screen(&self, screen: usize) {
        self.screen.store(screen, Ordering::Relaxed);
    }
    pub fn set_quality(&self, level: u8) {
        self.quality.store(level.min(2), Ordering::Relaxed);
    }
    pub fn set_h264(&self, on: bool) {
        self.h264.store(on, Ordering::Relaxed);
    }
}

pub struct Frame {
    pub seq: u32,
    pub width: u16,
    pub height: u16,
    pub flags: u8,
    pub data: Vec<u8>,
}

struct Video {
    encoder: video::Encoder,
    size: (u32, u32),
}

/// H.264 needs even sides; drop the odd column or row.
fn even(pixels: &[u8], width: u32, height: u32) -> (u32, u32, Vec<u8>) {
    let (w, h) = (width & !1, height & !1);
    let data = pixels
        .chunks_exact(width as usize * 4)
        .take(h as usize)
        .flat_map(|row| &row[..w as usize * 4])
        .copied()
        .collect();
    (w, h, data)
}

/// Runs until `stop` is set or the receiver goes away. The receiver holding
/// pictures back is how a slow link shows.
pub fn run(
    desktop: &dyn Desktop,
    wanted: &Wanted,
    stop: &AtomicBool,
    frames: &Sender<Frame>,
) -> Result<(), String> {
    run_at(Pace::default(), desktop, wanted, stop, frames)
}

fn run_at(
    pace: Pace,
    desktop: &dyn Desktop,
    wanted: &Wanted,
    stop: &AtomicBool,
    frames: &Sender<Frame>,
) -> Result<(), String> {
    let mut screen = wanted.screen();
    let mut source = desktop.frames(screen)?;
    let period = Duration::from_millis(1000 / TARGET_FPS);
    let (mut seq, mut hash, mut settling) = (0u32, 0u64, 0u8);
    let mut settings = (usize::MAX, u8::MAX, false);
    let mut adapt = Adapt::new(pace, Instant::now());
    let mut video: Option<Video> = None;
    // Set once if this computer has no video encoder.
    let mut no_video = false;
    let mut last: Option<(u32, u32, Vec<u8>)> = None;

    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        let now = (
            wanted.screen(),
            wanted.quality.load(Ordering::Relaxed),
            wanted.h264.load(Ordering::Relaxed),
        );
        if now != settings {
            // A newly chosen quality is tried as chosen.
            if now.1 != settings.1 {
                adapt = Adapt::new(pace, started);
            }
            if now.0 != screen {
                if let Ok(next) = desktop.frames(now.0) {
                    (source, screen) = (next, now.0);
                }
            }
            // Start over: a new picture and, for video, a key frame.
            (settings, hash, video) = (now, 0, None);
        }
        let (max_edge, jpeg_quality, bit_rate) = lowered(now.1, adapt.step());
        let mut waited = Duration::ZERO;

        let picture = match source.next(hash, max_edge)? {
            Capture::Changed {
                hash: new,
                w,
                h,
                pixels,
            } => {
                hash = new;
                settling = SETTLE_FRAMES;
                Some((w, h, pixels))
            }
            Capture::Unchanged if video.is_some() && settling > 0 => {
                settling -= 1;
                last.take()
            }
            Capture::Unchanged => None,
        };

        if let Some((w, h, pixels)) = picture {
            let mut encoded = None;
            if now.2 && !no_video {
                let (w, h, pixels) = even(&pixels, w, h);
                if video.as_ref().is_none_or(|v| v.size != (w, h)) {
                    match video::Encoder::new(w, h, bit_rate) {
                        Ok(encoder) => {
                            video = Some(Video {
                                encoder,
                                size: (w, h),
                            })
                        }
                        Err(_) => no_video = true,
                    }
                }
                match video.as_mut().map(|v| v.encoder.encode(&pixels)) {
                    Some(Ok(out)) => {
                        let key = if out.keyframe { KEYFRAME } else { 0 };
                        encoded = Some((w, h, H264 | key, out.data));
                    }
                    // A failing encoder costs picture quality, not the session.
                    Some(Err(_)) => (video, no_video) = (None, true),
                    None => {}
                }
            }
            let (width, height, flags, data) = match encoded {
                Some(encoded) => encoded,
                None => (
                    w,
                    h,
                    KEYFRAME,
                    encode::encode_jpeg(w, h, &pixels, jpeg_quality)?,
                ),
            };
            let frame = Frame {
                seq,
                width: width as u16,
                height: height as u16,
                flags,
                data,
            };
            let waiting = Instant::now();
            if frames.blocking_send(frame).is_err() {
                break;
            }
            waited = waiting.elapsed();
            seq = seq.wrapping_add(1);
            last = Some((w, h, pixels));
        }
        if adapt.observe(waited, Instant::now()) {
            // As above: a new picture at the new settings.
            (hash, video) = (0, None);
        }
        std::thread::sleep(period.saturating_sub(started.elapsed()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::Simulated;

    #[test]
    fn quality_falls_and_rises_without_going_back_and_forth() {
        let pace = Pace {
            window: Duration::from_secs(2),
            calm: Duration::from_secs(10),
        };
        let start = Instant::now();
        let mut adapt = Adapt::new(pace, start);
        let at = |s: u64| start + Duration::from_secs(s);
        let busy = Duration::from_millis(1800);
        for (n, step) in [1, 2, 3, 3, 3].into_iter().enumerate() {
            adapt.observe(busy, at(2 * (n as u64 + 1)));
            assert_eq!(adapt.step(), step, "bounded");
        }
        // A link that is fine at step 1 and too slow at step 0, for an hour.
        let mut changes = Vec::new();
        for second in (12..3600).step_by(2) {
            let waited = if adapt.step() == 0 {
                busy
            } else {
                Duration::ZERO
            };
            if adapt.observe(waited, at(second)) {
                changes.push(second);
            }
        }
        // Tries to go up again ever more rarely: once every 160 s at the end.
        assert!(changes.len() < 60, "{} changes", changes.len());
        let last = changes[changes.len() - 1] - changes[changes.len() - 3];
        assert!(last >= 160, "{last}");
        // A middling load changes nothing.
        let step = adapt.step();
        for second in (3600..3700).step_by(2) {
            assert!(!adapt.observe(Duration::from_millis(600), at(second)));
        }
        assert_eq!(adapt.step(), step);
    }

    #[test]
    fn every_level_stays_within_bounds() {
        for chosen in 0..3 {
            let (mut edge, mut jpeg, mut rate) = QUALITY[usize::from(chosen)];
            for step in 0..10 {
                let now = lowered(chosen, step);
                assert!(now.0 <= edge && now.1 <= jpeg && now.2 <= rate);
                assert!(now.0 >= MIN_EDGE && now.1 >= MIN_JPEG && now.2 >= MIN_BIT_RATE);
                (edge, jpeg, rate) = now;
            }
        }
    }

    #[test]
    fn a_slow_reader_gets_smaller_pictures_and_a_fast_one_gets_them_back() {
        let folder = std::env::temp_dir().join(format!("stream-{}", std::process::id()));
        let desktop = Simulated::new(true, folder.clone());
        // Fastest caps the edge at 1280, so only the lowest step shrinks
        // this 960 wide screen.
        let wanted = Wanted::default();
        wanted.set_quality(0);
        let stop = AtomicBool::new(false);
        let pace = Pace {
            window: Duration::from_millis(200),
            calm: Duration::from_millis(400),
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        std::thread::scope(|threads| {
            let pipeline = threads.spawn(|| run_at(pace, &desktop, &wanted, &stop, &tx));
            assert_eq!(rx.blocking_recv().unwrap().width, 960);
            // Takes a picture only now and then, until they are smaller.
            let limit = Instant::now() + Duration::from_secs(20);
            while rx.blocking_recv().unwrap().width != 640 {
                assert!(Instant::now() < limit, "never got smaller");
                std::thread::sleep(Duration::from_millis(150));
            }
            let limit = Instant::now() + Duration::from_secs(20);
            while rx.blocking_recv().unwrap().width != 960 {
                assert!(Instant::now() < limit, "never came back");
            }
            stop.store(true, Ordering::Relaxed);
            drop(rx);
            pipeline.join().unwrap().unwrap();
        });
        let _ = std::fs::remove_dir_all(folder);
    }
}
