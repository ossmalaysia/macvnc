# HP media

RustCrypto SRTP AES-256-CTR/HMAC-SHA1-80 receive, replay protection, Apple
HEVC DONL/AP/FU reassembly, shared HEVC decoder, and CTU-padded band composition.
The decoder loads **FFmpeg 7 or FFmpeg 8** shared libraries from
`MACVNC_FFMPEG_DIR`, or from beside the executable. Accepted Windows DLL majors:
FFmpeg 7 = avutil-59, swresample-5, avcodec-61, swscale-8; FFmpeg 8 = avutil-60,
swresample-6, avcodec-62, swscale-9 (and their distribution's dependencies).
All four majors must match one release; other majors (including FFmpeg master,
avcodec-63) are rejected before ABI structure access. Keep FFmpeg license
and corresponding source information with distributed libraries.

One shared decoder context retains Apple's cross-band reference pictures.
Slice threading uses the host CPU without frame-thread reorder latency.
Software decode is the default. The app's "Use GPU decoding (NVIDIA)" checkbox
(start value from `MACVNC_HW_DECODE=nvdec`) opts in to NVIDIA NVDEC through FFmpeg's `hevc_cuvid` decoder (HEVC 4:4:4 needs a Turing or newer
GPU). Frames return in system memory and share the swscale path. If the driver
or `hevc_cuvid` is missing, the decoder opens in software and reports why; the
app's runtime policy (`HardwareFallback`) moves a session to software after
hardware failures. NVDEC rejects pictures under 144 pixels per axis. Each
NVDEC packet ends with two access unit delimiters, because FFmpeg's cuvid
wrapper does not mark the end of a picture and NVIDIA's parser would otherwise
hold every picture until the next one arrives. NVDEC conceals missing
references silently, so `take_reference_errors` stays 0 on that path.
Decoder errors do not flush the shared reference buffer.

`audio` handles the Mac's system audio: RTP payload type 101, one raw AAC-ELD
access unit per 10 ms packet, 48 kHz stereo. Apple signals low-delay SBR, which
FFmpeg rejects (`AVERROR_PATCHWELCOME`, checked to master 2026-11) and the
Media Foundation AAC decoder does not support. `AacEldDecoder` therefore gives
FFmpeg Apple's AudioSpecificConfig with `ldSbrPresentFlag` cleared
(`f8 e6 50 00`); FFmpeg's ELD frame decoder skips the SBR bits that follow the
core, so the output is the band-limited core. It is configured through
`AVCodecParameters` (a prefix that is the same in FFmpeg 7 and 8), so no
`AVCodecContext` offsets are written. `SequenceTracker`, `PlayoutBuffer`
(60 ms start, 250 ms cap) and `LinearResampler` are pure and unit-tested.
Protocol facts come from iShareScreen `proxy/media/aac_eld.py` and
`proxy/protocol/offers.py`.

Groups are bounded by time, bytes, packet count, and source count. Marker
packets are held briefly so reordered earlier fragments can arrive. Incomplete
fragment units and sequence gaps are discarded. The caller should rate-limit
FIR requests after loss; cryptographic failures must never trigger auth retry.

The canvas keeps its negotiated size and clips CTU padding from the final
band. It does not wait for matching timestamps across unchanged bands.

`cargo test` runs synthetic tests. `cargo test --test native_decode -- --ignored`
also validates real libavcodec HEVC 4:4:4 decoding and PTS routing, and the
NVDEC tests on a machine with an NVIDIA GPU. The tiny red-frame fixtures were
generated locally using FFmpeg/libx265 and, for the 256x192 NVDEC fixture,
FFmpeg `hevc_nvenc`. They contain no desktop content. FFmpeg 7 conceals a
missing reference with a frame; FFmpeg 8 drops it. Both raise the counter.

Protocol references inspected: RFC 3711 and RFC 7798; iShareScreen
`proxy/media/hevc.py`, `proxy/media/nalu.py`, `frontend/desktop/gpu.py` at
https://github.com/renegadelink/iShareScreen (AGPL-3.0-or-later).
FFI struct prefix definitions match the FFmpeg n7.1 and n8.1 public headers.
FFmpeg 8 removed `AVFrame.key_frame`; each release keeps its own `#[repr(C)]`
prefix with compile-time offset checks.

Security boundaries: `MACVNC_FFMPEG_DIR` must be an absolute directory. On
Windows, dependency loading searches only that DLL's directory and System32
using `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`; it
does not fall back to the working directory or PATH. See Microsoft's
[LoadLibraryEx documentation](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw).
All four native-library major versions are checked. This is not signature or
integrity verification: the chosen directory and its DLLs must remain trusted.
The dependency-search hardening is Windows-specific. Before `hevc_cuvid`
opens, `nvcuda.dll` and `nvcuvid.dll` are loaded with
`LOAD_LIBRARY_SEARCH_SYSTEM32` only, so FFmpeg's later bare-name
`LoadLibrary` calls resolve to those modules and never search CWD or PATH. A
machine without both DLLs in System32 does not try NVDEC.

Frame dimensions are checked before arithmetic or allocation (16,384 per axis,
32 million pixels); initial RGBA allocations report reservation failure instead
of aborting. The same checks cover decoder output and compositor input. Pending
compressed packet groups have a combined 32 MiB cap as well as individual AU,
packet-count and lifetime limits. These bounds do not impose a whole-process
memory quota: FFmpeg's reference-picture buffers, framebuffer snapshots and UI
textures require additional memory. The decoder keeps at most two returned RGBA
buffers for reuse (one picture each). The C decoder and unsafe ABI adapter remain
trusted native code, and allocation failure in other components can still end
the process.
