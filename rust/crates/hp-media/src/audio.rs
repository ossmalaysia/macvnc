//! Apple HP system audio: RTP payload type 101 on UDP 5900, one raw
//! AAC-ELD access unit per packet (48 kHz stereo, 480 samples, 10 ms).
//!
//! Apple encodes AAC-ELD with low-delay SBR. FFmpeg (checked up to master,
//! 2026-11) rejects low-delay SBR with AVERROR_PATCHWELCOME, and the Windows
//! Media Foundation AAC decoder has no ELD support. FFmpeg's ELD decoder skips
//! any bits that follow the core channel elements, and the low-delay SBR data
//! comes after them. So this module configures FFmpeg with Apple's stream
//! configuration minus the SBR flag and decodes the core only: valid audio
//! without the high band that SBR rebuilds. A full-band decoder can replace
//! [`AacEldDecoder`] later; nothing else depends on how it decodes.
use crate::decoder::{Api, Ctx};
use crate::is_rtcp;
use anyhow::{bail, Result};
use std::{collections::VecDeque, ffi::c_int, ptr, time::Duration};

pub const PAYLOAD_TYPE: u8 = 101;
pub const SAMPLE_RATE: u32 = 48_000;
pub const CHANNELS: usize = 2;
/// Samples per channel in one access unit (10 ms at 48 kHz).
pub const FRAME_SAMPLES: usize = 480;
/// Apple's AudioSpecificConfig (ISO/IEC 14496-3): AOT 39 (ER AAC-ELD), 48 kHz,
/// stereo, 480-sample frames, ldSbrPresentFlag = 1 with one SBR header.
pub const APPLE_CONFIG: [u8; 6] = [0xf8, 0xe6, 0x51, 0x32, 0xe0, 0x00];
/// The same configuration with ldSbrPresentFlag = 0 (bit 23) and therefore no
/// SBR header; eldExtType ELDEXT_TERM follows at once.
pub const CORE_CONFIG: [u8; 4] = [0xf8, 0xe6, 0x50, 0x00];
/// Apple sends four zero bytes for digital silence.
const SILENCE_AU_MAX: usize = 4;
/// Apple's audio tier is about 21 kbps (about 26 bytes per packet); anything
/// near a UDP datagram is not a valid access unit for this stream.
const MAX_ACCESS_UNIT: usize = 1500;

/// True for an RTP (not RTCP) datagram with Apple's audio payload type. The
/// RTP header is not encrypted by SRTP, so this runs before authentication.
pub fn is_audio_rtp(datagram: &[u8]) -> bool {
    datagram.len() >= 12
        && datagram[0] >> 6 == 2
        && !is_rtcp(datagram)
        && datagram[1] & 127 == PAYLOAD_TYPE
}

const AVMEDIA_TYPE_AUDIO: c_int = 1;
const AV_CODEC_ID_AAC: c_int = 0x15002;
const AV_SAMPLE_FMT_FLTP: c_int = 8;
const AV_INPUT_BUFFER_PADDING_SIZE: usize = 64;
const AVERROR_EAGAIN: c_int = -11;
const AVERROR_EOF: c_int = -541478725;
/// `AVCodecParameters` prefix, identical in the FFmpeg 7 and 8 public headers.
#[repr(C)]
struct ParametersPrefix {
    codec_type: c_int,
    codec_id: c_int,
    codec_tag: u32,
    extradata: *mut u8,
    extradata_size: c_int,
}
#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(ParametersPrefix, codec_id) == 4);
    assert!(offset_of!(ParametersPrefix, extradata) == 16);
    assert!(offset_of!(ParametersPrefix, extradata_size) == 24);
};

/// FFmpeg AAC-ELD core decoder. Output is interleaved stereo f32 at 48 kHz.
pub struct AacEldDecoder {
    ctx: Ctx,
    frame: Ctx,
    pcm: Vec<f32>,
    // Dropped last: the FFmpeg libraries must outlive every FFmpeg object.
    api: Api,
}
impl AacEldDecoder {
    pub fn new() -> Result<Self> {
        unsafe {
            let api = Api::load()?;
            let codec = (api.find)(c"aac".as_ptr());
            if codec.is_null() {
                bail!("FFmpeg build has no AAC decoder")
            }
            let mut ctx = (api.alloc)(codec);
            if ctx.is_null() {
                bail!("AAC context allocation failed")
            }
            if let Err(error) = configure(&api, ctx) {
                (api.free)(&mut ctx);
                return Err(error);
            }
            if (api.open)(ctx, codec, ptr::null_mut()) < 0 {
                (api.free)(&mut ctx);
                bail!("AAC-ELD decoder could not open")
            }
            let frame = (api.frame_alloc)();
            if frame.is_null() {
                (api.free)(&mut ctx);
                bail!("Frame allocation failed")
            }
            Ok(Self {
                ctx,
                frame,
                pcm: Vec::with_capacity(FRAME_SAMPLES * CHANNELS),
                api,
            })
        }
    }
    /// The FFmpeg release (7 or 8) whose libraries were loaded.
    pub fn ffmpeg_release(&self) -> u32 {
        self.api.release()
    }
    /// Decodes one RTP payload into interleaved stereo samples. An error means
    /// the access unit was rejected; the caller conceals it with silence.
    pub fn decode(&mut self, payload: &[u8]) -> Result<&[f32]> {
        self.pcm.clear();
        if payload.is_empty() || payload.len() > MAX_ACCESS_UNIT {
            bail!("AAC-ELD access unit size out of range")
        }
        if payload.len() <= SILENCE_AU_MAX && payload.iter().all(|b| *b == 0) {
            self.pcm.resize(FRAME_SAMPLES * CHANNELS, 0.0);
            return Ok(&self.pcm);
        }
        unsafe {
            let mut packet = (self.api.packet_alloc)();
            if packet.is_null() {
                bail!("Packet allocation failed")
            }
            if (self.api.packet_new)(packet, payload.len() as c_int) < 0 || (*packet).data.is_null()
            {
                (self.api.packet_free)(&mut packet);
                bail!("Packet buffer allocation failed")
            }
            ptr::copy_nonoverlapping(payload.as_ptr(), (*packet).data, payload.len());
            let code = (self.api.send)(self.ctx, packet);
            (self.api.packet_free)(&mut packet);
            if code < 0 && code != AVERROR_EAGAIN {
                bail!("AAC-ELD packet rejected ({code})")
            }
            loop {
                let code = (self.api.receive)(self.ctx, self.frame);
                if code == AVERROR_EAGAIN || code == AVERROR_EOF {
                    break;
                }
                if code < 0 {
                    bail!("AAC-ELD frame rejected ({code})")
                }
                let result = self.append_frame();
                (self.api.frame_unref)(self.frame);
                result?;
            }
        }
        Ok(&self.pcm)
    }
    unsafe fn append_frame(&mut self) -> Result<()> {
        let view = self.api.frame_view(self.frame);
        if view.format != AV_SAMPLE_FMT_FLTP {
            bail!("Unexpected AAC sample format {}", view.format)
        }
        let samples = usize::try_from(view.nb_samples).unwrap_or(0);
        if samples == 0 || samples > 4 * FRAME_SAMPLES || view.data[0].is_null() {
            bail!("AAC frame size out of range")
        }
        let left = std::slice::from_raw_parts(view.data[0].cast::<f32>(), samples);
        // A mono stream has no second plane: play it on both channels.
        let right = if view.data[1].is_null() {
            left
        } else {
            std::slice::from_raw_parts(view.data[1].cast::<f32>(), samples)
        };
        for (l, r) in left.iter().zip(right) {
            self.pcm.push(sanitize(*l));
            self.pcm.push(sanitize(*r));
        }
        Ok(())
    }
}
impl Drop for AacEldDecoder {
    fn drop(&mut self) {
        unsafe {
            (self.api.frame_free)(&mut self.frame);
            (self.api.free)(&mut self.ctx);
        }
    }
}
/// Gives the context Apple's stream configuration without SBR. Uses
/// `AVCodecParameters` so no `AVCodecContext` field offsets are written.
unsafe fn configure(api: &Api, ctx: Ctx) -> Result<()> {
    let mut parameters = (api.par_alloc)();
    if parameters.is_null() {
        bail!("AAC parameter allocation failed")
    }
    let extradata =
        (api.malloc_zeroed)(CORE_CONFIG.len() + AV_INPUT_BUFFER_PADDING_SIZE).cast::<u8>();
    if extradata.is_null() {
        (api.par_free)(&mut parameters);
        bail!("AAC configuration allocation failed")
    }
    ptr::copy_nonoverlapping(CORE_CONFIG.as_ptr(), extradata, CORE_CONFIG.len());
    let prefix = parameters.cast::<ParametersPrefix>();
    (*prefix).codec_type = AVMEDIA_TYPE_AUDIO;
    (*prefix).codec_id = AV_CODEC_ID_AAC;
    (*prefix).extradata = extradata;
    (*prefix).extradata_size = CORE_CONFIG.len() as c_int;
    // avcodec_parameters_free also frees the extradata copy it owns.
    let code = (api.par_to_context)(ctx, parameters);
    (api.par_free)(&mut parameters);
    if code < 0 {
        bail!("AAC configuration rejected ({code})")
    }
    // Older releases need the rate in the context for the ER frame path.
    if (api.opt)(ctx, c"ar".as_ptr(), i64::from(SAMPLE_RATE), 0) < 0 {
        bail!("AAC sample rate rejected")
    }
    Ok(())
}
fn sanitize(sample: f32) -> f32 {
    if sample.is_finite() {
        sample.clamp(-1.0, 1.0)
    } else {
        0.0
    }
}
/// How one audio packet relates to the packets before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrival {
    /// Newer than every packet so far. `lost` packets are missing in between.
    InOrder { lost: u16 },
    /// A duplicate or a packet older than one already played: drop it.
    Late,
}
/// Tracks the RTP sequence number of the one audio source. SRTP already drops
/// replays; this only orders playback, because a late frame cannot be played.
#[derive(Default)]
pub struct SequenceTracker {
    last: Option<u16>,
}
impl SequenceTracker {
    pub fn observe(&mut self, sequence: u16) -> Arrival {
        let Some(last) = self.last else {
            self.last = Some(sequence);
            return Arrival::InOrder { lost: 0 };
        };
        let delta = sequence.wrapping_sub(last);
        if delta == 0 || delta >= 0x8000 {
            return Arrival::Late;
        }
        self.last = Some(sequence);
        Arrival::InOrder { lost: delta - 1 }
    }
}
/// Lost packets up to this count are replaced with silence, so the playout
/// level stays steady; a longer gap is a stream restart and is not filled.
pub const MAX_CONCEALED_FRAMES: u16 = 5;

/// Bounded buffer between the decoder thread and the audio device. Playback
/// starts when `target` is buffered. Above `limit` (network burst or clock
/// drift), the oldest audio is dropped back to `target`, so latency stays
/// bounded. When it runs empty, it waits for `target` again.
pub struct PlayoutBuffer {
    frames: VecDeque<[f32; 2]>,
    target: usize,
    limit: usize,
    playing: bool,
    underruns: u64,
    dropped_frames: u64,
}
impl PlayoutBuffer {
    pub fn new(target: Duration, limit: Duration) -> Self {
        let frames = |d: Duration| (d.as_secs_f64() * f64::from(SAMPLE_RATE)).round() as usize;
        let target = frames(target).max(1);
        let limit = frames(limit).max(target + 1);
        Self {
            frames: VecDeque::with_capacity(limit + FRAME_SAMPLES),
            target,
            limit,
            playing: false,
            underruns: 0,
            dropped_frames: 0,
        }
    }
    /// Adds interleaved stereo samples (an odd trailing sample is ignored).
    pub fn push(&mut self, interleaved: &[f32]) {
        self.frames
            .extend(interleaved.as_chunks::<2>().0.iter().copied());
        if self.frames.len() > self.limit {
            let excess = self.frames.len() - self.target;
            self.frames.drain(..excess);
            self.dropped_frames += excess as u64;
        }
    }
    /// One stereo frame for the device; silence while buffering.
    pub fn next_frame(&mut self) -> [f32; 2] {
        if !self.playing {
            if self.frames.len() < self.target {
                return [0.0; 2];
            }
            self.playing = true;
        }
        self.frames.pop_front().unwrap_or_else(|| {
            self.playing = false;
            self.underruns += 1;
            [0.0; 2]
        })
    }
    pub fn level(&self) -> Duration {
        Duration::from_secs_f64(self.frames.len() as f64 / f64::from(SAMPLE_RATE))
    }
    /// Times the device found the buffer empty while playing.
    pub fn underruns(&self) -> u64 {
        self.underruns
    }
    /// Frames dropped to keep the buffer under its limit.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }
}

/// Linear-interpolation rate converter for devices that do not run at 48 kHz.
/// The decoded core has no content above the SBR crossover, so linear
/// interpolation adds little audible error here.
pub struct LinearResampler {
    step: f64,
    position: f64,
    previous: [f32; 2],
    current: [f32; 2],
}
impl LinearResampler {
    pub fn new(input_rate: u32, output_rate: u32) -> Self {
        Self {
            step: f64::from(input_rate) / f64::from(output_rate.max(1)),
            position: 1.0,
            previous: [0.0; 2],
            current: [0.0; 2],
        }
    }
    /// The next output frame. `pull` supplies input frames in order.
    pub fn next(&mut self, mut pull: impl FnMut() -> [f32; 2]) -> [f32; 2] {
        while self.position >= 1.0 {
            self.previous = self.current;
            self.current = pull();
            self.position -= 1.0;
        }
        let t = self.position as f32;
        self.position += self.step;
        [
            self.previous[0] + (self.current[0] - self.previous[0]) * t,
            self.previous[1] + (self.current[1] - self.previous[1]) * t,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bits(bytes: &[u8], start: usize, count: usize) -> u32 {
        (start..start + count).fold(0, |value, i| {
            value << 1 | u32::from(bytes[i / 8] >> (7 - i % 8) & 1)
        })
    }
    #[test]
    fn core_config_is_apples_config_without_sbr() {
        for config in [&APPLE_CONFIG[..], &CORE_CONFIG[..]] {
            assert_eq!(bits(config, 0, 5), 31, "escape object type");
            assert_eq!(bits(config, 5, 6) + 32, 39, "ER AAC-ELD");
            assert_eq!(bits(config, 11, 4), 3, "48 kHz");
            assert_eq!(bits(config, 15, 4), 2, "stereo");
            assert_eq!(bits(config, 19, 1), 1, "480-sample frames");
            assert_eq!(bits(config, 20, 3), 0, "no resilience tools");
        }
        assert_eq!(bits(&APPLE_CONFIG, 23, 1), 1, "Apple signals low-delay SBR");
        assert_eq!(
            bits(&CORE_CONFIG, 23, 1),
            0,
            "the core decoder must not see SBR"
        );
        assert_eq!(bits(&CORE_CONFIG, 24, 4), 0, "ELDEXT_TERM");
    }
    #[test]
    fn audio_rtp_is_recognised_before_decryption() {
        let mut rtp = [0u8; 20];
        rtp[0] = 0x80;
        rtp[1] = PAYLOAD_TYPE;
        assert!(is_audio_rtp(&rtp));
        rtp[1] = 0x80 | PAYLOAD_TYPE;
        assert!(
            is_audio_rtp(&rtp),
            "the marker bit does not change the type"
        );
        rtp[1] = 100;
        assert!(!is_audio_rtp(&rtp), "video payload type");
        rtp[1] = 200;
        assert!(!is_audio_rtp(&rtp), "RTCP sender report");
        assert!(!is_audio_rtp(&[0]), "pinhole keepalive byte");
    }
    #[test]
    fn sequence_tracker_orders_and_counts_losses_across_wrap() {
        let mut t = SequenceTracker::default();
        assert_eq!(t.observe(65534), Arrival::InOrder { lost: 0 });
        assert_eq!(t.observe(65535), Arrival::InOrder { lost: 0 });
        assert_eq!(t.observe(2), Arrival::InOrder { lost: 2 });
        assert_eq!(t.observe(2), Arrival::Late, "duplicate");
        assert_eq!(t.observe(1), Arrival::Late, "older than played audio");
        assert_eq!(t.observe(3), Arrival::InOrder { lost: 0 });
    }
    #[test]
    fn playout_buffer_prebuffers_underruns_and_stays_bounded() {
        let ms = Duration::from_millis;
        let mut b = PlayoutBuffer::new(ms(1), ms(2)); // 48 and 96 frames
        let block = |v: f32, frames: usize| vec![v; frames * 2];
        b.push(&block(0.5, 47));
        assert_eq!(b.next_frame(), [0.0; 2], "still buffering below target");
        b.push(&block(0.5, 1));
        assert_eq!(b.next_frame(), [0.5; 2], "starts at target");
        for _ in 0..47 {
            b.next_frame();
        }
        assert_eq!(b.underruns(), 0);
        assert_eq!(b.next_frame(), [0.0; 2]);
        assert_eq!(b.underruns(), 1, "ran empty while playing");
        b.push(&block(0.25, 200));
        assert_eq!(b.level(), ms(1), "a burst is cut back to the target");
        assert_eq!(b.dropped_frames(), 152);
        assert_eq!(b.next_frame(), [0.25; 2], "the newest audio is kept");
    }
    #[test]
    fn resampler_interpolates_and_passes_equal_rates_through() {
        let input = [[0.0, 0.0], [1.0, -1.0], [2.0, -2.0], [3.0, -3.0]];
        let mut same = LinearResampler::new(48_000, 48_000);
        let mut i = 0;
        let mut pull = || {
            let f = input.get(i).copied().unwrap_or([0.0; 2]);
            i += 1;
            f
        };
        let out: Vec<_> = (0..4).map(|_| same.next(&mut pull)).collect();
        assert_eq!(
            out,
            [[0.0, 0.0], [0.0, 0.0], [1.0, -1.0], [2.0, -2.0]],
            "one frame of delay"
        );
        let mut up = LinearResampler::new(24_000, 48_000);
        let mut j = 0;
        let mut pull = || {
            let f = input.get(j).copied().unwrap_or([0.0; 2]);
            j += 1;
            f
        };
        let out: Vec<_> = (0..6).map(|_| up.next(&mut pull)[0]).collect();
        assert_eq!(out, [0.0, 0.0, 0.0, 0.5, 1.0, 1.5]);
    }
}
