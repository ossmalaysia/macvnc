//! Plays the Mac's system audio (issue #39). All audio work runs on its own
//! thread and the device callback, so it never delays the video session loop:
//! the session thread only copies each audio datagram into a bounded queue.
use anyhow::{Context, Result};
use hp_media::{
    audio::{
        AacEldDecoder, Arrival, PlayoutBuffer, SequenceTracker, CHANNELS, FRAME_SAMPLES,
        MAX_CONCEALED_FRAMES, PAYLOAD_TYPE,
    },
    SrtpReceiver,
};
use serde::Serialize;
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Playback starts with this much audio buffered (network jitter margin).
const PLAYOUT_TARGET: Duration = Duration::from_millis(60);
/// More than this is cut back to the target, so delay cannot grow.
const PLAYOUT_LIMIT: Duration = Duration::from_millis(250);
/// Datagrams waiting for the audio thread: 64 packets are 640 ms of audio.
const QUEUE_PACKETS: usize = 64;

/// Volume and mute, shared with the UI. Changes apply at once.
pub struct AudioControls {
    volume: AtomicU32,
    muted: AtomicBool,
}
impl Default for AudioControls {
    fn default() -> Self {
        Self {
            volume: AtomicU32::new(1.0f32.to_bits()),
            muted: AtomicBool::new(false),
        }
    }
}
impl AudioControls {
    pub fn volume(&self) -> f32 {
        f32::from_bits(self.volume.load(Ordering::Relaxed))
    }
    pub fn set_volume(&self, volume: f32) {
        let volume = if volume.is_finite() {
            volume.clamp(0.0, 1.0)
        } else {
            1.0
        };
        self.volume.store(volume.to_bits(), Ordering::Relaxed);
    }
    pub fn muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }
    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
    }
    fn gain(&self) -> f32 {
        if self.muted() {
            0.0
        } else {
            // Perceived loudness is closer to the square of the slider position.
            let v = self.volume();
            v * v
        }
    }
}

#[derive(Default)]
struct Counters {
    packets: AtomicU64,
    queue_full: AtomicU64,
    authenticated: AtomicU64,
    late: AtomicU64,
    lost: AtomicU64,
    decoded_frames: AtomicU64,
    concealed_frames: AtomicU64,
    decode_errors: AtomicU64,
    underruns: AtomicU64,
    dropped_frames: AtomicU64,
    other_source: AtomicU64,
    source_switches: AtomicU64,
    sources: AtomicU64,
    buffer_ms: AtomicU64,
    device_rate: AtomicU64,
    device_channels: AtomicU64,
    state: Mutex<String>,
}
/// Aggregate audio telemetry for diagnostics. No audio content.
#[derive(Clone, Default, Serialize)]
pub struct AudioReport {
    pub state: String,
    pub packets: u64,
    pub queue_full: u64,
    pub authenticated: u64,
    pub late: u64,
    pub lost: u64,
    pub decoded_frames: u64,
    pub concealed_frames: u64,
    pub decode_errors: u64,
    pub underruns: u64,
    pub dropped_frames: u64,
    /// Authenticated packets from an RTP source that is not the one playing.
    pub other_source: u64,
    pub source_switches: u64,
    /// Distinct authenticated RTP sources seen on the audio port.
    pub sources: u64,
    pub buffer_ms: u64,
    pub device_rate: u64,
    pub device_channels: u64,
}

/// One session's audio. Dropping it stops playback and joins the thread.
pub struct AudioPipeline {
    sender: Option<SyncSender<Vec<u8>>>,
    worker: Option<JoinHandle<()>>,
    counters: Arc<Counters>,
}
impl AudioPipeline {
    pub fn start(receive_key: &[u8; 46], controls: Arc<AudioControls>) -> Self {
        let key = Zeroizing::new(*receive_key);
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(QUEUE_PACKETS);
        let counters = Arc::new(Counters::default());
        *counters.state.lock().unwrap() = "starting".into();
        let shared = counters.clone();
        let worker = std::thread::Builder::new()
            .name("macvnc-audio".into())
            .spawn(move || {
                let state = match run(&key, &receiver, &controls, &shared) {
                    Ok(()) => "stopped".to_string(),
                    Err(error) => format!("unavailable: {error:#}"),
                };
                *shared.state.lock().unwrap() = state;
            });
        let worker = match worker {
            Ok(worker) => Some(worker),
            Err(_) => {
                *counters.state.lock().unwrap() = "unavailable: no audio thread".into();
                None
            }
        };
        Self {
            sender: Some(sender),
            worker,
            counters,
        }
    }
    /// Queues one audio datagram. Never blocks: a full queue drops it.
    pub fn offer(&self, datagram: &[u8]) {
        self.counters.packets.fetch_add(1, Ordering::Relaxed);
        if let Some(sender) = &self.sender {
            if let Err(TrySendError::Full(_)) = sender.try_send(datagram.to_vec()) {
                self.counters.queue_full.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    pub fn report(&self) -> AudioReport {
        let c = &self.counters;
        let n = |v: &AtomicU64| v.load(Ordering::Relaxed);
        AudioReport {
            state: c.state.lock().unwrap().clone(),
            packets: n(&c.packets),
            queue_full: n(&c.queue_full),
            authenticated: n(&c.authenticated),
            late: n(&c.late),
            lost: n(&c.lost),
            decoded_frames: n(&c.decoded_frames),
            concealed_frames: n(&c.concealed_frames),
            decode_errors: n(&c.decode_errors),
            underruns: n(&c.underruns),
            dropped_frames: n(&c.dropped_frames),
            other_source: n(&c.other_source),
            source_switches: n(&c.source_switches),
            sources: n(&c.sources),
            buffer_ms: n(&c.buffer_ms),
            device_rate: n(&c.device_rate),
            device_channels: n(&c.device_channels),
        }
    }
}
impl Drop for AudioPipeline {
    fn drop(&mut self) {
        // Closing the queue ends the thread within one receive timeout; the
        // output stream is dropped with it, so playback stops on disconnect.
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run(
    key: &[u8; 46],
    receiver: &mpsc::Receiver<Vec<u8>>,
    controls: &Arc<AudioControls>,
    counters: &Arc<Counters>,
) -> Result<()> {
    let mut srtp = SrtpReceiver::new(key)?;
    let mut decoder = AacEldDecoder::new().context("AAC-ELD decoder")?;
    let buffer = Arc::new(Mutex::new(PlayoutBuffer::new(
        PLAYOUT_TARGET,
        PLAYOUT_LIMIT,
    )));
    let _stream = output::open(buffer.clone(), controls.clone(), counters.clone())?;
    *counters.state.lock().unwrap() = "playing".into();
    let silence = [0.0f32; FRAME_SAMPLES * CHANNELS];
    let mut sources = SourceSelector::default();
    let mut sequence = SequenceTracker::default();
    loop {
        let datagram = match receiver.recv_timeout(Duration::from_millis(200)) {
            Ok(datagram) => datagram,
            Err(RecvTimeoutError::Timeout) => {
                publish(&buffer, counters);
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        // Unauthenticated, replayed or malformed packets are dropped silently.
        let Some(packet) = srtp.unprotect(&datagram).ok().flatten() else {
            continue;
        };
        if packet.pt != PAYLOAD_TYPE {
            continue;
        }
        counters.authenticated.fetch_add(1, Ordering::Relaxed);
        // Each RTP source has its own sequence space. Mixing two sources in
        // one order check drops good packets as late, so play one source.
        match sources.select(packet.ssrc, Instant::now()) {
            Selection::Other => {
                counters.other_source.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Selection::Switched => {
                sequence = SequenceTracker::default();
                counters.source_switches.fetch_add(1, Ordering::Relaxed);
            }
            Selection::Active => {}
        }
        counters
            .sources
            .store(sources.seen() as u64, Ordering::Relaxed);
        match sequence.observe(packet.seq) {
            Arrival::Late => {
                counters.late.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Arrival::InOrder { lost } if lost > 0 => {
                counters.lost.fetch_add(u64::from(lost), Ordering::Relaxed);
                if lost <= MAX_CONCEALED_FRAMES {
                    let mut b = buffer.lock().unwrap();
                    for _ in 0..lost {
                        b.push(&silence);
                    }
                    counters
                        .concealed_frames
                        .fetch_add(u64::from(lost), Ordering::Relaxed);
                }
            }
            Arrival::InOrder { .. } => {}
        }
        match decoder.decode(&packet.payload) {
            Ok(pcm) => {
                buffer.lock().unwrap().push(pcm);
                counters.decoded_frames.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                buffer.lock().unwrap().push(&silence);
                counters.decode_errors.fetch_add(1, Ordering::Relaxed);
                counters.concealed_frames.fetch_add(1, Ordering::Relaxed);
            }
        }
        publish(&buffer, counters);
    }
}
/// A source that has sent nothing for this long is replaced by the next one.
const SOURCE_IDLE: Duration = Duration::from_millis(300);
#[derive(Debug, PartialEq, Eq)]
enum Selection {
    Active,
    Switched,
    Other,
}
/// Chooses which RTP source plays. The first source plays until it is idle
/// for `SOURCE_IDLE`; then the next source that sends takes over.
#[derive(Default)]
struct SourceSelector {
    active: Option<(u32, Instant)>,
    seen: Vec<u32>,
}
impl SourceSelector {
    fn select(&mut self, ssrc: u32, now: Instant) -> Selection {
        if !self.seen.contains(&ssrc) && self.seen.len() < 16 {
            self.seen.push(ssrc);
        }
        match self.active {
            Some((active, _)) if active == ssrc => {
                self.active = Some((ssrc, now));
                Selection::Active
            }
            Some((_, last)) if now.duration_since(last) < SOURCE_IDLE => Selection::Other,
            previous => {
                self.active = Some((ssrc, now));
                if previous.is_some() {
                    Selection::Switched
                } else {
                    Selection::Active
                }
            }
        }
    }
    fn seen(&self) -> usize {
        self.seen.len()
    }
}
fn publish(buffer: &Mutex<PlayoutBuffer>, counters: &Counters) {
    let b = buffer.lock().unwrap();
    counters.underruns.store(b.underruns(), Ordering::Relaxed);
    counters
        .dropped_frames
        .store(b.dropped_frames(), Ordering::Relaxed);
    counters
        .buffer_ms
        .store(b.level().as_millis() as u64, Ordering::Relaxed);
}

#[cfg(windows)]
mod output {
    use super::{AudioControls, Counters};
    use anyhow::{anyhow, bail, Context, Result};
    use cpal::{
        traits::{DeviceTrait, HostTrait, StreamTrait},
        FromSample, SampleFormat, SizedSample, Stream, StreamConfig,
    };
    use hp_media::audio::{LinearResampler, PlayoutBuffer, SAMPLE_RATE};
    use std::sync::{atomic::Ordering, Arc, Mutex};

    /// Opens the default Windows output device in shared mode at its own rate
    /// and channel count; the callback converts from 48 kHz stereo.
    pub(super) fn open(
        buffer: Arc<Mutex<PlayoutBuffer>>,
        controls: Arc<AudioControls>,
        counters: Arc<Counters>,
    ) -> Result<Stream> {
        let device = cpal::default_host()
            .default_output_device()
            .ok_or_else(|| anyhow!("no audio output device"))?;
        let supported = device
            .default_output_config()
            .context("audio output configuration")?;
        let config: StreamConfig = supported.config();
        counters
            .device_rate
            .store(u64::from(config.sample_rate), Ordering::Relaxed);
        counters
            .device_channels
            .store(u64::from(config.channels), Ordering::Relaxed);
        let stream = match supported.sample_format() {
            SampleFormat::F32 => build::<f32>(&device, config, buffer, controls),
            SampleFormat::I16 => build::<i16>(&device, config, buffer, controls),
            SampleFormat::I32 => build::<i32>(&device, config, buffer, controls),
            other => bail!("unsupported audio output format {other}"),
        }?;
        stream.play().context("start audio output")?;
        Ok(stream)
    }
    fn build<T>(
        device: &cpal::Device,
        config: StreamConfig,
        buffer: Arc<Mutex<PlayoutBuffer>>,
        controls: Arc<AudioControls>,
    ) -> Result<Stream>
    where
        T: SizedSample + FromSample<f32>,
    {
        let channels = usize::from(config.channels.max(1));
        let mut resampler = LinearResampler::new(SAMPLE_RATE, config.sample_rate);
        let stream = device
            .build_output_stream::<T, _, _>(
                config,
                move |out: &mut [T], _| {
                    let gain = controls.gain();
                    // One short lock per device period; the decoder thread
                    // only holds it to append one 10 ms frame.
                    let mut b = buffer.lock().unwrap_or_else(|p| p.into_inner());
                    for frame in out.chunks_mut(channels) {
                        let [l, r] = resampler.next(|| b.next_frame());
                        write_frame(frame, l * gain, r * gain);
                    }
                },
                // Device loss ends output; diagnostics show the stalled buffer.
                |_| {},
                None,
            )
            .context("open audio output stream")?;
        Ok(stream)
    }
    fn write_frame<T: FromSample<f32>>(frame: &mut [T], left: f32, right: f32) {
        match frame {
            [mono] => *mono = T::from_sample_((left + right) * 0.5),
            [l, r, rest @ ..] => {
                *l = T::from_sample_(left);
                *r = T::from_sample_(right);
                for s in rest {
                    *s = T::from_sample_(0.0f32);
                }
            }
            [] => {}
        }
    }
}
#[cfg(not(windows))]
mod output {
    use super::{AudioControls, Counters};
    use anyhow::{bail, Result};
    use hp_media::audio::PlayoutBuffer;
    use std::sync::{Arc, Mutex};
    pub(super) struct Stream;
    pub(super) fn open(
        _buffer: Arc<Mutex<PlayoutBuffer>>,
        _controls: Arc<AudioControls>,
        _counters: Arc<Counters>,
    ) -> Result<Stream> {
        bail!("audio playback is implemented for Windows only")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn controls_clamp_and_mute() {
        let c = AudioControls::default();
        assert_eq!(c.gain(), 1.0);
        c.set_volume(0.5);
        assert_eq!(c.gain(), 0.25, "squared slider for perceived loudness");
        c.set_volume(7.0);
        assert_eq!(c.volume(), 1.0);
        c.set_volume(f32::NAN);
        assert_eq!(c.volume(), 1.0);
        c.set_muted(true);
        assert_eq!(c.gain(), 0.0);
    }
    #[test]
    fn source_selector_plays_one_source_and_fails_over_when_idle() {
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        let mut s = SourceSelector::default();
        assert_eq!(s.select(1, ms(0)), Selection::Active);
        assert_eq!(
            s.select(2, ms(5)),
            Selection::Other,
            "a second source is not mixed in"
        );
        assert_eq!(s.select(1, ms(10)), Selection::Active);
        assert_eq!(s.select(2, ms(200)), Selection::Other);
        assert_eq!(
            s.select(2, ms(400)),
            Selection::Switched,
            "source 1 went idle"
        );
        assert_eq!(s.select(1, ms(410)), Selection::Other);
        assert_eq!(s.seen(), 2);
    }
    #[test]
    fn pipeline_stops_cleanly_and_drops_unauthenticated_packets() {
        let pipeline = AudioPipeline::start(&[7; 46], Arc::new(AudioControls::default()));
        let mut forged = vec![0x80, PAYLOAD_TYPE, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9];
        forged.extend([0; 30]);
        pipeline.offer(&forged);
        std::thread::sleep(Duration::from_millis(50));
        let report = pipeline.report();
        assert_eq!(report.packets, 1);
        assert_eq!(report.authenticated, 0, "a forged packet fails SRTP");
        drop(pipeline); // must join, not hang
    }
}
