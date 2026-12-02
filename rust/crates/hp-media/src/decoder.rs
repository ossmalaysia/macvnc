//! FFmpeg 7/8 ABI adapter. Only stable public struct prefixes are accessed;
//! runtime major versions are checked before any structure access.
//!
//! The optional NVIDIA path opens FFmpeg's `hevc_cuvid` decoder by name. It
//! returns frames in system memory, so no `AVCodecContext` hardware fields are
//! written and the swscale path is shared with software decode.
use crate::{allocate_rgba, rgba_len, AccessUnit, RgbaFrame};
use anyhow::{anyhow, bail, Context, Result};
use libloading::Library;
use std::{
    collections::BTreeMap,
    ffi::{c_char, c_int, c_void, CStr},
    path::{Path, PathBuf},
    ptr,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::{Duration, Instant},
};
fn decoder_directory(path: &Path) -> Result<PathBuf> {
    // A drive-relative or CWD-relative environment setting can resolve to an
    // attacker-controlled directory after a launcher changes working directory.
    if !path.is_absolute() {
        bail!("MACVNC_FFMPEG_DIR must be an absolute directory")
    }
    let directory = path
        .canonicalize()
        .context("Decoder directory is unavailable")?;
    if !directory.is_dir() {
        bail!("Decoder path is not a directory")
    }
    Ok(directory)
}
unsafe fn load_decoder_library(path: &Path) -> Result<Library> {
    #[cfg(windows)]
    {
        use libloading::os::windows::{
            Library as WindowsLibrary, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        // Absolute main DLL plus its sibling directory and System32 only. The
        // default dependency search would additionally consult CWD and PATH.
        Ok(WindowsLibrary::load_with_flags(
            path,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )?
        .into())
    }
    #[cfg(not(windows))]
    {
        Ok(Library::new(path)?)
    }
}
/// One FFmpeg release whose public struct prefixes this adapter has audited.
/// All four library majors must match one row before any structure access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Abi {
    release: u32,
    avutil: u32,
    swresample: u32,
    avcodec: u32,
    swscale: u32,
}
/// Newest first: a directory holds one release, and a deliberately supplied
/// newer build should win. FFmpeg master (avcodec-63) is not final ABI.
const ABIS: [Abi; 2] = [
    Abi {
        release: 8,
        avutil: 60,
        swresample: 6,
        avcodec: 62,
        swscale: 9,
    },
    Abi {
        release: 7,
        avutil: 59,
        swresample: 5,
        avcodec: 61,
        swscale: 8,
    },
];
fn library_file(base: &str, major: u32) -> String {
    if cfg!(target_os = "windows") {
        format!("{base}-{major}.dll")
    } else {
        format!("lib{base}.so.{major}")
    }
}
impl Abi {
    /// Load order matters: avcodec and swscale depend on avutil/swresample.
    fn libraries(self) -> [(String, &'static [u8], u32); 4] {
        [
            (
                library_file("avutil", self.avutil),
                b"avutil_version\0",
                self.avutil,
            ),
            (
                library_file("swresample", self.swresample),
                b"swresample_version\0",
                self.swresample,
            ),
            (
                library_file("avcodec", self.avcodec),
                b"avcodec_version\0",
                self.avcodec,
            ),
            (
                library_file("swscale", self.swscale),
                b"swscale_version\0",
                self.swscale,
            ),
        ]
    }
}
struct ReferenceCounter {
    context: AtomicUsize,
    count: AtomicU64,
    decode_errors: AtomicU64,
}
// Fixed capacity, no allocations/locks/panics in FFmpeg's slice-worker callback.
static REFERENCE_COUNTERS: [ReferenceCounter; 16] = [const {
    ReferenceCounter {
        context: AtomicUsize::new(0),
        count: AtomicU64::new(0),
        decode_errors: AtomicU64::new(0),
    }
}; 16];
type LogCallback = unsafe extern "C" fn(*mut c_void, c_int, *const c_char, *mut c_void);
unsafe extern "C" fn count_reference_error(
    context: *mut c_void,
    level: c_int,
    format: *const c_char,
    _arguments: *mut c_void,
) {
    if context.is_null() || format.is_null() || level > 24 {
        return;
    }
    // Inspect only the trusted static format string. Never format varargs or
    // write FFmpeg log output: arguments may contain untrusted stream content.
    let missing_reference = CStr::from_ptr(format)
        .to_bytes()
        .starts_with(b"Could not find ref with POC");
    if !missing_reference && level > 16 {
        return;
    }
    for slot in &REFERENCE_COUNTERS {
        if slot.context.load(Ordering::Acquire) == context as usize {
            let counter = if missing_reference {
                &slot.count
            } else {
                &slot.decode_errors
            };
            // Equivalent saturating update on both older Rust and Rust 1.99,
            // where fetch_update is deprecated in favor of try_update.
            let mut previous = counter.load(Ordering::Relaxed);
            loop {
                match counter.compare_exchange_weak(
                    previous,
                    previous.saturating_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(current) => previous = current,
                }
            }
            break;
        }
    }
}
#[repr(C)]
pub(crate) struct Packet {
    buf: *mut c_void,
    pub(crate) pts: i64,
    pub(crate) dts: i64,
    pub(crate) data: *mut u8,
    size: c_int,
}
/// `AVFrame` prefix up to `pts` in FFmpeg 7 (`FF_API_FRAME_KEY` still set).
#[repr(C)]
struct FrameV7 {
    data: [*mut u8; 8],
    linesize: [c_int; 8],
    extended_data: *mut *mut u8,
    width: c_int,
    height: c_int,
    nb_samples: c_int,
    format: c_int,
    key_frame: c_int,
    pict_type: c_int,
    sar: [c_int; 2],
    pts: i64,
}
/// FFmpeg 8 removed `key_frame`. On 64-bit targets `pts` keeps its offset
/// only because of alignment padding, so each release keeps its own layout.
#[repr(C)]
struct FrameV8 {
    data: [*mut u8; 8],
    linesize: [c_int; 8],
    extended_data: *mut *mut u8,
    width: c_int,
    height: c_int,
    nb_samples: c_int,
    format: c_int,
    pict_type: c_int,
    sar: [c_int; 2],
    pts: i64,
}
// Offsets from the n7.1 and n8.1 public headers on LP64/LLP64 targets.
#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(FrameV7, format) == 116 && offset_of!(FrameV8, format) == 116);
    assert!(offset_of!(FrameV7, sar) == 128 && offset_of!(FrameV8, sar) == 124);
    assert!(offset_of!(FrameV7, pts) == 136 && offset_of!(FrameV8, pts) == 136);
};
/// The fields the adapter reads, copied out of the release-specific layout.
pub(crate) struct FrameView {
    pub(crate) data: [*mut u8; 8],
    linesize: [c_int; 8],
    width: c_int,
    height: c_int,
    pub(crate) nb_samples: c_int,
    pub(crate) format: c_int,
    pts: i64,
}
macro_rules! frame_view {
    ($f:expr) => {
        FrameView {
            data: $f.data,
            linesize: $f.linesize,
            width: $f.width,
            height: $f.height,
            nb_samples: $f.nb_samples,
            format: $f.format,
            pts: $f.pts,
        }
    };
}
pub(crate) type Ctx = *mut c_void;
pub(crate) struct Api {
    _libs: Vec<Library>,
    abi: Abi,
    pub(crate) find: unsafe extern "C" fn(*const c_char) -> *const c_void,
    pub(crate) alloc: unsafe extern "C" fn(*const c_void) -> Ctx,
    pub(crate) open: unsafe extern "C" fn(Ctx, *const c_void, *mut Ctx) -> c_int,
    pub(crate) free: unsafe extern "C" fn(*mut Ctx),
    pub(crate) send: unsafe extern "C" fn(Ctx, *const Packet) -> c_int,
    pub(crate) receive: unsafe extern "C" fn(Ctx, Ctx) -> c_int,
    pub(crate) packet_alloc: unsafe extern "C" fn() -> *mut Packet,
    pub(crate) packet_new: unsafe extern "C" fn(*mut Packet, c_int) -> c_int,
    pub(crate) packet_free: unsafe extern "C" fn(*mut *mut Packet),
    pub(crate) frame_alloc: unsafe extern "C" fn() -> Ctx,
    pub(crate) frame_free: unsafe extern "C" fn(*mut Ctx),
    pub(crate) frame_unref: unsafe extern "C" fn(Ctx),
    pub(crate) opt: unsafe extern "C" fn(Ctx, *const c_char, i64, c_int) -> c_int,
    pub(crate) sws_get: unsafe extern "C" fn(
        Ctx,
        c_int,
        c_int,
        c_int,
        c_int,
        c_int,
        c_int,
        c_int,
        Ctx,
        Ctx,
        *const f64,
    ) -> Ctx,
    pub(crate) sws_scale: unsafe extern "C" fn(
        Ctx,
        *const *const u8,
        *const c_int,
        c_int,
        c_int,
        *const *mut u8,
        *const c_int,
    ) -> c_int,
    pub(crate) sws_free: unsafe extern "C" fn(Ctx),
    pub(crate) par_alloc: unsafe extern "C" fn() -> Ctx,
    pub(crate) par_free: unsafe extern "C" fn(*mut Ctx),
    pub(crate) par_to_context: unsafe extern "C" fn(Ctx, Ctx) -> c_int,
    pub(crate) malloc_zeroed: unsafe extern "C" fn(usize) -> *mut c_void,
}
impl Api {
    pub(crate) unsafe fn load() -> Result<Self> {
        let dir = std::env::var_os("MACVNC_FFMPEG_DIR")
            .map(PathBuf::from)
            .or_else(|| std::env::current_exe().ok()?.parent().map(PathBuf::from))
            .ok_or_else(|| anyhow!("Cannot locate decoder directory"))?;
        let dir = decoder_directory(&dir)?;
        // Pick the release by its avcodec file, then require every major to match.
        let abi = ABIS
            .into_iter()
            .find(|abi| dir.join(library_file("avcodec", abi.avcodec)).is_file())
            .ok_or_else(|| {
                anyhow!("FFmpeg 7 or 8 shared libraries unavailable; set MACVNC_FFMPEG_DIR")
            })?;
        let mut libs = vec![];
        for (name, symbol, major) in abi.libraries() {
            let lib = load_decoder_library(&dir.join(&name))
                .with_context(|| format!("FFmpeg {} library {name} unavailable", abi.release))?;
            let f = lib.get::<unsafe extern "C" fn() -> u32>(symbol)?;
            if f() >> 16 != major {
                bail!("Unsupported FFmpeg ABI")
            }
            libs.push(lib);
        }
        let u = &libs[0];
        let c = &libs[2];
        let s = &libs[3];
        // Silent callback counts concealed missing-reference events. A decoded
        // grey frame can otherwise look successful because receive_frame=0.
        let callback =
            u.get::<unsafe extern "C" fn(Option<LogCallback>)>(b"av_log_set_callback\0")?;
        callback(Some(count_reference_error));
        let log = u.get::<unsafe extern "C" fn(c_int)>(b"av_log_set_level\0")?;
        log(24);
        macro_rules! sym {
            ($l:ident,$n:literal) => {
                *$l.get(concat!($n, "\0").as_bytes())?
            };
        }
        Ok(Self {
            find: sym!(c, "avcodec_find_decoder_by_name"),
            alloc: sym!(c, "avcodec_alloc_context3"),
            open: sym!(c, "avcodec_open2"),
            free: sym!(c, "avcodec_free_context"),
            send: sym!(c, "avcodec_send_packet"),
            receive: sym!(c, "avcodec_receive_frame"),
            packet_alloc: sym!(c, "av_packet_alloc"),
            packet_new: sym!(c, "av_new_packet"),
            packet_free: sym!(c, "av_packet_free"),
            frame_alloc: sym!(u, "av_frame_alloc"),
            frame_free: sym!(u, "av_frame_free"),
            frame_unref: sym!(u, "av_frame_unref"),
            opt: sym!(u, "av_opt_set_int"),
            sws_get: sym!(s, "sws_getCachedContext"),
            sws_scale: sym!(s, "sws_scale"),
            sws_free: sym!(s, "sws_freeContext"),
            par_alloc: sym!(c, "avcodec_parameters_alloc"),
            par_free: sym!(c, "avcodec_parameters_free"),
            par_to_context: sym!(c, "avcodec_parameters_to_context"),
            malloc_zeroed: sym!(u, "av_mallocz"),
            abi,
            _libs: libs,
        })
    }
}
impl Api {
    pub(crate) fn release(&self) -> u32 {
        self.abi.release
    }
    pub(crate) unsafe fn frame_view(&self, frame: Ctx) -> FrameView {
        if self.abi.release >= 8 {
            frame_view!(&*frame.cast::<FrameV8>())
        } else {
            frame_view!(&*frame.cast::<FrameV7>())
        }
    }
}
/// Which FFmpeg decoder produces frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecoderBackend {
    Software,
    Nvdec,
}
impl DecoderBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::Nvdec => "NVIDIA NVDEC",
        }
    }
}
/// The user's hardware decode preference. Software stays the default until
/// the live test matrix in docs/HARDWARE_DECODE_PLAN.md is complete.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HardwareDecode {
    #[default]
    Off,
    Nvdec,
}
impl HardwareDecode {
    pub const ENV: &'static str = "MACVNC_HW_DECODE";
    pub fn from_env() -> Self {
        Self::parse(std::env::var(Self::ENV).ok().as_deref())
    }
    /// Unknown values keep the safe default instead of failing the session.
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("nvdec" | "cuda" | "auto" | "on" | "1") => Self::Nvdec,
            _ => Self::Off,
        }
    }
}
/// The result of one access unit on a hardware decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardwareOutcome {
    Decoded,
    Failed,
}
/// Session policy that decides when to stop using hardware decode. Once it
/// returns true, the caller reopens in software and does not try hardware
/// again for the session.
#[derive(Debug, Default)]
pub struct HardwareFallback {
    decoded: u64,
    failures: u32,
}
impl HardwareFallback {
    /// Consecutive failures that end hardware decode after it has worked.
    pub const MAX_FAILURES: u32 = 3;
    pub fn record(&mut self, outcome: HardwareOutcome) -> bool {
        match outcome {
            HardwareOutcome::Decoded => {
                self.decoded += 1;
                self.failures = 0;
                false
            }
            HardwareOutcome::Failed => {
                self.failures += 1;
                // A failure before any good picture means this GPU cannot decode
                // the stream (format, profile or size). After good pictures,
                // allow isolated failures: packet loss affects software too.
                self.decoded == 0 || self.failures >= Self::MAX_FAILURES
            }
        }
    }
}
pub struct DecodedTile {
    pub tile: usize,
    pub pts: i64,
    pub frame: RgbaFrame,
}
pub struct HevcDecoder {
    ctx: Ctx,
    frame: Ctx,
    sws: Ctx,
    routes: BTreeMap<i64, usize>,
    reference_slot: usize,
    backend: DecoderBackend,
    fallback_reason: Option<String>,
    /// RGBA buffers handed back by the caller; swscale overwrites them fully.
    spare: Vec<Vec<u8>>,
    convert_time: Duration,
    // Field order is drop order after Drop::drop frees the context: the NVIDIA
    // driver and FFmpeg libraries must outlive every FFmpeg object.
    _driver: Vec<Library>,
    api: Api,
}
const SOFTWARE_OPTIONS: [(&CStr, i64); 4] = [
    // SLICE threads preserve one shared DPB and add no frame-thread latency.
    (c"threads", 0),
    (c"thread_type", 2),
    (c"flags", 1 << 19),
    (c"max_pixels", 32 * 1024 * 1024),
];
/// Two HEVC access unit delimiters (NAL type 35, pic_type 2 = any slice type).
/// FFmpeg's cuvid wrapper never sets CUVID_PKT_ENDOFPICTURE (checked n7.1 to
/// master), so NVIDIA's parser ends a picture only when a complete following
/// NAL arrives: without this, every band would wait for the next access unit.
/// The second delimiter's start code completes the first; the dangling second
/// one is completed by the next packet's start code. Software decode never sees it.
const NVDEC_END_OF_PICTURE: [u8; 14] = [0, 0, 0, 1, 0x46, 0x01, 0x50, 0, 0, 0, 1, 0x46, 0x01, 0x50];
// AV_CODEC_FLAG_LOW_DELAY sets cuvid's ulMaxDisplayDelay to 0 (no reorder queue).
const NVDEC_OPTIONS: [(&CStr, i64); 2] = [(c"flags", 1 << 19), (c"max_pixels", 32 * 1024 * 1024)];
unsafe fn open_codec(api: &Api, name: &CStr, options: &[(&CStr, i64)]) -> Result<Ctx> {
    let codec = (api.find)(name.as_ptr());
    if codec.is_null() {
        bail!("FFmpeg build has no {} decoder", name.to_string_lossy())
    }
    let mut ctx = (api.alloc)(codec);
    if ctx.is_null() {
        bail!("HEVC context allocation failed")
    }
    for (key, value) in options {
        if (api.opt)(ctx, key.as_ptr(), *value, 0) < 0 {
            (api.free)(&mut ctx);
            bail!("HEVC configuration failed")
        }
    }
    if (api.open)(ctx, codec, ptr::null_mut()) < 0 {
        (api.free)(&mut ctx);
        bail!("{} decoder could not open", name.to_string_lossy())
    }
    Ok(ctx)
}
/// FFmpeg's ffnvcodec loader calls LoadLibrary("nvcuda.dll") with the default
/// search order, which reaches CWD and PATH when the driver is absent. Loading
/// both driver DLLs from System32 first makes those bare-name loads resolve to
/// the already-loaded modules, and skips NVDEC on machines without the driver.
#[cfg(windows)]
unsafe fn load_nvidia_driver() -> Result<Vec<Library>> {
    use libloading::os::windows::{Library as WindowsLibrary, LOAD_LIBRARY_SEARCH_SYSTEM32};
    ["nvcuda.dll", "nvcuvid.dll"]
        .into_iter()
        .map(|name| {
            WindowsLibrary::load_with_flags(name, LOAD_LIBRARY_SEARCH_SYSTEM32)
                .map(Library::from)
                .with_context(|| format!("NVIDIA driver library {name} not found in System32"))
        })
        .collect()
}
#[cfg(not(windows))]
unsafe fn load_nvidia_driver() -> Result<Vec<Library>> {
    Ok(vec![])
}
impl HevcDecoder {
    /// Software decode, the default and the reference behavior.
    pub fn new() -> Result<Self> {
        Self::open(HardwareDecode::Off)
    }
    /// Opens the preferred decoder. A hardware decoder that cannot open (no
    /// driver, no cuvid in this FFmpeg build) falls back to software, and
    /// `fallback_reason` says why. Only a software failure is an error.
    pub fn open(preference: HardwareDecode) -> Result<Self> {
        unsafe {
            let api = Api::load()?;
            let mut fallback_reason = None;
            if preference == HardwareDecode::Nvdec {
                let driver = load_nvidia_driver();
                match driver.and_then(|driver| {
                    open_codec(&api, c"hevc_cuvid", &NVDEC_OPTIONS).map(|ctx| (ctx, driver))
                }) {
                    Ok((ctx, driver)) => {
                        return Self::with_context(api, ctx, DecoderBackend::Nvdec, driver, None)
                    }
                    Err(error) => fallback_reason = Some(format!("{error:#}")),
                }
            }
            let ctx = open_codec(&api, c"hevc", &SOFTWARE_OPTIONS)?;
            Self::with_context(api, ctx, DecoderBackend::Software, vec![], fallback_reason)
        }
    }
    unsafe fn with_context(
        api: Api,
        mut ctx: Ctx,
        backend: DecoderBackend,
        driver: Vec<Library>,
        fallback_reason: Option<String>,
    ) -> Result<Self> {
        {
            let frame = (api.frame_alloc)();
            if frame.is_null() {
                (api.free)(&mut ctx);
                bail!("Frame allocation failed")
            }
            let reference_slot = REFERENCE_COUNTERS.iter().position(|slot| {
                slot.context
                    .compare_exchange(0, ctx as usize, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            });
            let Some(reference_slot) = reference_slot else {
                let mut frame = frame;
                (api.frame_free)(&mut frame);
                (api.free)(&mut ctx);
                bail!("Too many simultaneous native decoders")
            };
            REFERENCE_COUNTERS[reference_slot]
                .count
                .store(0, Ordering::Relaxed);
            REFERENCE_COUNTERS[reference_slot]
                .decode_errors
                .store(0, Ordering::Relaxed);
            Ok(Self {
                ctx,
                frame,
                sws: ptr::null_mut(),
                routes: BTreeMap::new(),
                reference_slot,
                backend,
                fallback_reason,
                spare: Vec::new(),
                convert_time: Duration::ZERO,
                _driver: driver,
                api,
            })
        }
    }
    pub fn backend(&self) -> DecoderBackend {
        self.backend
    }
    /// Why the requested hardware decoder was not used, if it was requested.
    pub fn fallback_reason(&self) -> Option<&str> {
        self.fallback_reason.as_deref()
    }
    /// Returns a finished RGBA buffer for reuse, so a picture does not cost a
    /// fresh 4-bytes-per-pixel allocation and zero fill. At most two are kept.
    pub fn recycle(&mut self, pixels: Vec<u8>) {
        if self.spare.len() < 2 && pixels.capacity() > 0 {
            self.spare.push(pixels);
        }
    }
    /// Time spent in colour conversion (swscale) since the last call.
    pub fn take_convert_time(&mut self) -> Duration {
        std::mem::take(&mut self.convert_time)
    }
    fn take_buffer(&mut self, width: u32, height: u32) -> Result<Vec<u8>> {
        let length = rgba_len(width, height)?;
        if let Some(mut pixels) = self.spare.pop() {
            if pixels.capacity() >= length {
                // Only growth is zero-filled; swscale writes every byte (rows checked).
                pixels.resize(length, 0);
                return Ok(pixels);
            }
        }
        allocate_rgba(width, height)
    }
    /// The FFmpeg release (7 or 8) whose libraries were loaded.
    pub fn ffmpeg_release(&self) -> u32 {
        self.api.abi.release
    }
    /// Missing-reference concealment can emit grey pixels without a decode
    /// failure. Request a rate-limited FIR when this rises; do not flush the
    /// shared DPB or request a keyframe for every individual missing reference.
    pub fn take_reference_errors(&mut self) -> u64 {
        REFERENCE_COUNTERS[self.reference_slot]
            .count
            .swap(0, Ordering::AcqRel)
    }
    /// Other AV_LOG_ERROR-or-worse decoder events, excluding missing references.
    /// Some are concealed while receive_frame succeeds; suppress that output
    /// and request rate-limited recovery rather than publishing damaged pixels.
    pub fn take_decode_errors(&mut self) -> u64 {
        REFERENCE_COUNTERS[self.reference_slot]
            .decode_errors
            .swap(0, Ordering::AcqRel)
    }
    pub fn decode(&mut self, au: &AccessUnit) -> Result<Vec<DecodedTile>> {
        unsafe {
            if au.data.is_empty() || au.data.len() > 8 * 1024 * 1024 {
                bail!("HEVC access unit exceeds limit")
            }
            let trailer: &[u8] = match self.backend {
                DecoderBackend::Software => &[],
                DecoderBackend::Nvdec => &NVDEC_END_OF_PICTURE,
            };
            let size = au.data.len() + trailer.len();
            let mut packet = (self.api.packet_alloc)();
            if packet.is_null() {
                bail!("Packet allocation failed")
            }
            if (self.api.packet_new)(packet, size as c_int) < 0 {
                (self.api.packet_free)(&mut packet);
                bail!("Packet buffer allocation failed")
            }
            if (*packet).data.is_null() {
                (self.api.packet_free)(&mut packet);
                bail!("Packet buffer allocation failed")
            }
            ptr::copy_nonoverlapping(au.data.as_ptr(), (*packet).data, au.data.len());
            ptr::copy_nonoverlapping(
                trailer.as_ptr(),
                (*packet).data.add(au.data.len()),
                trailer.len(),
            );
            (*packet).pts = au.pts;
            (*packet).dts = au.pts;
            let mut out = vec![];
            let mut code = (self.api.send)(self.ctx, packet);
            if code == -11 {
                match self.drain() {
                    Ok(v) => out.extend(v),
                    Err(e) => {
                        (self.api.packet_free)(&mut packet);
                        return Err(e);
                    }
                }
                code = (self.api.send)(self.ctx, packet);
            }
            (self.api.packet_free)(&mut packet);
            if code < 0 {
                bail!("HEVC packet rejected ({code})")
            }
            self.routes.insert(au.pts, au.tile);
            while self.routes.len() > 1024 {
                self.routes.pop_first();
            }
            out.extend(self.drain()?);
            Ok(out)
        }
    }
    unsafe fn drain(&mut self) -> Result<Vec<DecodedTile>> {
        let mut out = vec![];
        loop {
            let code = (self.api.receive)(self.ctx, self.frame);
            if code == -11 || code == -541478725 {
                break;
            }
            if code < 0 {
                bail!("HEVC frame rejected ({code})")
            }
            let started = Instant::now();
            let result = self.convert();
            self.convert_time += started.elapsed();
            (self.api.frame_unref)(self.frame);
            if let Some(tile) = result? {
                out.push(tile)
            }
        }
        Ok(out)
    }
    unsafe fn convert(&mut self) -> Result<Option<DecodedTile>> {
        let f = self.api.frame_view(self.frame);
        let Some(tile) = self.routes.remove(&f.pts) else {
            return Ok(None);
        };
        rgba_len(
            f.width.try_into().context("Invalid HEVC width")?,
            f.height.try_into().context("Invalid HEVC height")?,
        )?;
        // AV_PIX_FMT_RGBA = 26 in both the FFmpeg 7 and 8 public enums. NVDEC
        // returns yuv444p/yuv444p16 frames in system memory, handled the same way.
        self.sws = (self.api.sws_get)(
            self.sws,
            f.width,
            f.height,
            f.format,
            f.width,
            f.height,
            26,
            2,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        );
        if self.sws.is_null() {
            bail!("Unsupported HEVC pixel format")
        }
        let mut pixels = self.take_buffer(f.width as u32, f.height as u32)?;
        let dst = [
            pixels.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ];
        let stride = [f.width * 4, 0, 0, 0];
        let rows = (self.api.sws_scale)(
            self.sws,
            f.data.as_ptr().cast(),
            f.linesize.as_ptr(),
            0,
            f.height,
            dst.as_ptr(),
            stride.as_ptr(),
        );
        if rows != f.height {
            bail!("Incomplete HEVC color conversion")
        }
        Ok(Some(DecodedTile {
            tile,
            pts: f.pts,
            frame: RgbaFrame {
                width: f.width as u32,
                height: f.height as u32,
                pixels,
            },
        }))
    }
}
impl Drop for HevcDecoder {
    fn drop(&mut self) {
        unsafe {
            (self.api.frame_free)(&mut self.frame);
            (self.api.free)(&mut self.ctx);
            if !self.sws.is_null() {
                (self.api.sws_free)(self.sws);
            }
            REFERENCE_COUNTERS[self.reference_slot]
                .context
                .store(0, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod abi_tests {
    use super::*;
    #[test]
    fn abi_rows_are_unique_and_newest_first() {
        assert_eq!(ABIS.map(|a| a.release), [8, 7]);
        assert_eq!(ABIS[1].libraries()[2].0, library_file("avcodec", 61));
        for abi in ABIS {
            let names = abi.libraries();
            assert!(names[0].0.contains("avutil") && names[3].0.contains("swscale"));
            assert!(names
                .iter()
                .all(|(_, symbol, _)| symbol.ends_with(b"_version\0")));
        }
        #[cfg(windows)]
        assert_eq!(ABIS[0].libraries()[2].0, "avcodec-62.dll");
    }
    #[test]
    fn hardware_fallback_is_immediate_before_any_picture() {
        let mut policy = HardwareFallback::default();
        assert!(policy.record(HardwareOutcome::Failed));
    }
    #[test]
    fn hardware_fallback_tolerates_isolated_failures_after_success() {
        use HardwareOutcome::{Decoded, Failed};
        let mut policy = HardwareFallback::default();
        assert!(!policy.record(Decoded));
        for _ in 0..10 {
            assert!(!policy.record(Failed));
            assert!(!policy.record(Failed));
            assert!(!policy.record(Decoded), "a good picture resets the count");
        }
        assert!(!policy.record(Failed));
        assert!(!policy.record(Failed));
        assert!(policy.record(Failed), "three failures in a row fall back");
    }
    #[test]
    fn hardware_preference_parses_conservatively() {
        for on in ["nvdec", " NVDEC ", "cuda", "auto", "on", "1"] {
            assert_eq!(HardwareDecode::parse(Some(on)), HardwareDecode::Nvdec);
        }
        for off in [
            None,
            Some(""),
            Some("0"),
            Some("off"),
            Some("d3d11va"),
            Some("yes please"),
        ] {
            assert_eq!(HardwareDecode::parse(off), HardwareDecode::Off);
        }
        assert_eq!(HardwareDecode::default(), HardwareDecode::Off);
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    #[test]
    fn library_directory_rejects_cwd_relative_and_file_paths() {
        for name in [".", "relative/ffmpeg", ""] {
            assert!(decoder_directory(Path::new(name)).is_err());
        }
        #[cfg(windows)]
        assert!(decoder_directory(Path::new("C:ffmpeg")).is_err());
        let exe = std::env::current_exe().unwrap();
        assert!(decoder_directory(&exe).is_err());
        let parent = exe.parent().unwrap();
        assert_eq!(
            decoder_directory(parent).unwrap(),
            parent.canonicalize().unwrap()
        );
    }
}
