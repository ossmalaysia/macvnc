# Hardware decode and FFmpeg 8 plan (issue #36)

Tracks [issue #36](https://github.com/ossmalaysia/macvnc/issues/36): Windows arm64 build and
NVIDIA hardware decode. This file records the findings and the order of work.

## Findings (2026-11-30)

| Item | Finding |
| --- | --- |
| arm64 build | Done in #38: native `windows-11-arm` CI job, PE-machine-based FFmpeg pick. |
| NVDEC in x64 FFmpeg | The pinned BtbN n7.1.5 win64 LGPL build already has `hevc_cuvid` (ffnvcodec). |
| NVDEC 4:4:4 | `hevc_cuvid` decodes HEVC Rext 4:4:4 to `yuv444p` in system memory (RTX 4060 checked). |
| NVDEC limits | Width and height must be 144..8192. Smaller pictures fail, so a software fallback is required. |
| NVDEC in arm64 FFmpeg | BtbN enables ffnvcodec for `winarm64` only after FFmpeg 8.1 (`50-ffnvcodec.sh`). That is why the community build needed master. |
| FFmpeg 8 ABI | Majors avutil-60, swresample-6, avcodec-62, swscale-9. `AVFrame.key_frame` is removed (`FF_API_FRAME_KEY`). `AVPacket` prefix, `AV_PIX_FMT_RGBA` (26) and the "Could not find ref with POC" message are unchanged. |
| FFmpeg master | avcodec-63 (FFmpeg 9 in progress). The ABI is not final, so the adapter does not accept it. |
| cuvid latency | No FFmpeg version sets `CUVID_PKT_ENDOFPICTURE`, so NVIDIA's parser holds each picture until the next access unit. Two trailing AUD NALs remove the delay (checked on one AU). |
| FFmpeg 8 concealment | FFmpeg 8 drops a picture with a missing reference; FFmpeg 7 emits a concealed one. Both raise the missing-reference counter. |
| Live result (3420x1258, YouTube) | Before the frame-path fixes, NVDEC showed 6 fps and software 11.7 fps of about 30 fps sent. One session thread was at 93% in both modes: the cost is after decode (colour conversion and full-screen copies), and `hevc_cuvid` adds its GPU wait to that thread. |
| Verified | Real decode tests pass on BtbN n7.1.5 and n8.1.3 win64 LGPL, software and NVDEC (RTX 4060 Laptop). |

## Design

1. **ABI table.** `hp-media` accepts FFmpeg 7 or FFmpeg 8 libraries. Each release has its own
   `#[repr(C)]` `AVFrame` prefix and compile-time offset checks. All four majors must match one row.
2. **NVDEC through `hevc_cuvid`.** The adapter opens the cuvid decoder by name. It does not set
   `AVCodecContext.hw_device_ctx`, so no deep `AVCodecContext` field offsets are used. Frames
   arrive in system memory, so the existing swscale path is unchanged.
3. **Opt-in.** The connect screen has a "Use GPU decoding (NVIDIA)" checkbox, off by default.
   `MACVNC_HW_DECODE=nvdec` sets its start value and enables hardware for `--probe` runs.
4. **Fallback.** Open failure (no driver, no cuvid in the build) falls back to software at once.
   Runtime failures go through `HardwareFallback`; when it trips, the session stays in software.
5. **DLL planting.** Before cuvid opens, `nvcuda.dll` and `nvcuvid.dll` are loaded from System32
   only. FFmpeg's later bare-name `LoadLibrary` then resolves to the loaded modules.

## Work items

- [x] Windows arm64 CI and packaging (#38)
- [x] FFmpeg 8 ABI audit and dual-ABI loader
- [x] Opt-in NVDEC path with open-time fallback
- [x] Runtime fallback policy: fall back at the first failure before any good picture, else after
      3 failures in a row (`HardwareFallback::MAX_FAILURES`)
- [x] Connect-screen checkbox for GPU decoding
- [x] Synthetic NVDEC fixture (`hevc_nvenc`, 256x192 red, no desktop content) and ignored GPU tests
- [x] Stage timers in diagnostics (`receive_ms`, `decode_ms`, `convert_ms`, `compose_ms`,
      `publish_ms`, `presented_frames`)
- [x] Copy-free single-band frame path: the compositor takes the decoded buffer, the UI
      snapshot is a move, and buffers return to the decoder
- [ ] Parallel colour conversion (swscale on one thread is the next measured cost)
- [ ] Packaging on FFmpeg 8.x (no NVDEC benefit on x64; arm64 needs a BtbN build with ffnvcodec)
- [ ] arm64 NVDEC: wait for a released FFmpeg with winarm64 ffnvcodec in BtbN, then pin it
- [ ] Save the GPU decoding choice in the profile (today it lasts until the app closes)
- [ ] D3D11VA path (needs `hw_device_ctx`, so per-major `AVCodecContext` offsets) — deferred
- [ ] Live test matrix: x64 + NVIDIA, x64 + Intel/AMD (fallback), arm64 + NVIDIA, arm64 Qualcomm (fallback)

## Known gaps

- NVDEC conceals missing references silently, so `take_reference_errors` stays 0 on the hardware
  path. Loss detection in the depacketizer (sequence gaps, loss epochs) still forces a keyframe.
- The backend reopens the decoder on each keyframe. A CUDA context costs more to create than a
  software context. Measure this in the live matrix before the default changes.
