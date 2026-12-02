# MacVNC v0.1.15 — native Rust HP client

Developed by [Anchor Sprint](https://anchorsprint.com).

Commercial and enterprise customization enquiries:
[oss@anchorsprint.com](mailto:oss@anchorsprint.com).
See [licensing](LICENSING.md) for current terms and the proposed source-available
model; the proposed usage limits do not override existing AGPL/MIT rights.

A native Windows desktop client for the Mac's built-in High Performance Screen
Sharing. The application, UI, input handling, authentication, encrypted control
channel, SRTP and packet assembly are Rust. HEVC decoding uses native FFmpeg 7
shared libraries; there is no Electron, browser, Node or Python runtime in the
Rust package.

## Platform support

The supported native package runs on **Windows x64** and controls a Mac running
macOS Screen Sharing. A native macOS controller build is not available yet, so
Mac-to-Mac control through MacVNC is currently unsupported. On two Macs, use
Apple's built-in **Screen Sharing** app (Finder → Go → Connect to Server →
`vnc://<mac-address>`) or Remote Management instead.

**Status: experimental native build.** Live 1080p validation covers authentication,
decoding and missing-reference recovery.
An idle login-screen black-picture issue is still under investigation; reconnecting
currently restores the picture in the reported case.
A language rewrite alone does not prove better FPS. Hardware HEVC acceleration is not currently enabled; the native
software decoder uses slice threading for Apple's HEVC 4:4:4 stream.

## Install (Windows x64)

Download **[MacVNC-Setup-win-x64.exe](https://github.com/ossmalaysia/macvnc/releases/latest/download/MacVNC-Setup-win-x64.exe)**
(always the newest release) and run it. It installs for your Windows user only,
into `%LOCALAPPDATA%\Programs\MacVNC`, with no administrator prompt, and adds
Start menu and desktop shortcuts plus an uninstaller under Settings → Apps.
Uninstalling keeps your saved connection.

Prefer no installer? Download `macvnc-rust-windows-x64.zip` from
[GitHub Releases](https://github.com/ossmalaysia/macvnc/releases/latest), extract
it and run `macvnc-app.exe` with every DLL beside it. Both forms update in-app.

Releases are unsigned, so Windows SmartScreen may ask for approval (More info →
Run anyway). `SHA256SUMS.txt` lists checksums for the installer and the ZIP.

## In-app updates (Windows x64)

MacVNC checks GitHub for newer stable releases at startup and every 12 hours
while open. When one is available the toolbar shows a highlighted
**⬆ Update · vX.Y.Z** button; click it to review **What's new**, then click
**Download and restart**. Download progress is shown while the app stays open.
After verifying the checksum and package, MacVNC closes, installs the update
and restarts. Its current Mac session disconnects; reconnect explicitly afterward.

Keep the app in a writable folder. Updates preserve saved connection profiles
and unrelated files; bundled runtime files, notices and `source/` are replaced,
so keep source edits elsewhere. If replacement or startup fails, the updater
attempts to restore and restart the previous version. A file transfer must finish
or be cancelled before starting an update. Downloads can be cancelled before
installation begins. Development builds and other platforms require manual updates.

Update packages require the `UPDATE.json` metadata now produced by
`scripts/package-rust.ps1`, alongside the release ZIP and `SHA256SUMS.txt`.
See [updater behavior and validation](docs/UPDATES.md).

## What it looks like

The connection screen keeps setup focused and shows the active HP mode, FPS,
latency, secure credential storage, and keyboard shortcut profile.

![MacVNC connection screen](docs/screenshots/connection-screen.png)

## Build and run from source (Windows x64)

Install stable Rust using rustup and Visual Studio C++ build tools with the
Windows SDK, then:

```powershell
cargo test --workspace
powershell -File scripts/build-rust.ps1 -Package
.\dist\macvnc-rust\macvnc-app.exe
```

The packaging script downloads a pinned, checksum-verified FFmpeg 7 LGPL shared
build. Keep its DLLs beside the executable. `dist/macvnc-rust` is the portable
package; it includes codec license/source notices. No Node installation is needed.
For development, set `MACVNC_FFMPEG_DIR` to the directory containing
`avcodec-61.dll`, `avutil-59.dll`, `swresample-5.dll`, and `swscale-8.dll` before
`cargo run -p macvnc-app`.

## Connect

The toolbar shows presented FPS and network round-trip latency (`RTT`, in ms).
On Windows, RTT comes from the OS estimate for the existing TCP connection,
read once per second without extra probes; it may stay unchanged while idle.
It does not measure video
decode, display or input-to-screen delay. `RTT —` means unavailable.

Enable Screen Sharing on an Apple-Silicon Mac running macOS Sonoma 14 or later.
Use the Mac address, port 5900 and an allowed macOS account. HP uses TCP 5900 and
UDP media; use a trusted, low-latency network. It can create a virtual display and
change the Mac's display/session behavior.

**Nearby Macs** lists Macs on the same local network that have Screen Sharing
turned on, found with Bonjour (the discovery Finder uses), with their name, model
and address. Click one to fill in its address and port, then enter the account and
click Connect; nothing connects automatically. The list refreshes every 30 seconds
while the connect screen is open, or click **Refresh**. Discovery only reaches the
local network segment: Macs behind a router, VPN, separate VLAN or guest Wi-Fi with
client isolation will not appear, so type their address instead. The connect screen
scrolls when the window is too short to show every option.

The Rust app imports the existing macvnc saved profile locally where Windows
DPAPI permits it. New profiles use DPAPI and never serialize the plaintext
password. The encrypted secret binds the destination and account; editing those
fields invalidates reuse. Older saved passwords remain available but require
one explicit Connect after checking the Mac address, then saving upgrades them.
A missing/decryption-failed password disables auto-connect. Rejected
logins are never retried automatically. The Rust Forget action prevents importing
legacy credentials again without deleting the older app's files.

Click the remote picture to capture keyboard and pointer. F11 toggles fullscreen.
Drag the Windows title bar, app name, or empty header area to move the client.
Double-click the app header to maximize or restore the window.
The keyboard supports Ctrl-as-Command and Native profiles. In Ctrl-as-Command
(the default), left Ctrl sends Command and right Ctrl or the Windows key sends
the Mac's Control key, so Control-C in Terminal is right Ctrl+C. In Native, Ctrl
sends Control and the Windows key sends Command.

The Mac display follows the MacVNC window by default (**Resolution → Fit window**): resize or
maximise the window and, after a moment, the Mac re-renders at the new size (up to 3840 × 2160)
without reconnecting. Choose **Fixed 1920 × 1080** to keep the previous fixed canvas.

Text clipboard works both ways. Copy on the Mac and the text lands on the
Windows clipboard (the status line says "Copied from Mac"); pasting it back
into the session uses the Mac's own pasteboard. Windows → Mac paste types the
text in. Images and files are not synchronised. Experimental
file transfer controls are available below. **Play Mac audio** (on by default)
plays the Mac's sound through the default Windows output, with Mute and a
volume slider in the toolbar. It is experimental: FFmpeg cannot decode Apple's
low-delay SBR yet, so high frequencies are missing
([#39](https://github.com/ossmalaysia/macvnc/issues/39),
[audio plan](docs/AUDIO_PLAN.md)).

**Use GPU decoding (NVIDIA)** on the connect screen is an opt-in NVDEC video decoder for
Turing or newer NVIDIA GPUs. It is off by default and falls back to software decoding
when the driver or GPU cannot decode the stream. See
[the hardware decode plan](docs/HARDWARE_DECODE_PLAN.md) for measured limits.

## Experimental file copy

While connected, click **Files**. To send a regular file, drop it into the Files
window or enter its full local path, enter an absolute destination folder on the
Mac, and confirm that replacing a file with the same name is acceptable. Click
**Send file**. To receive a file, enter its absolute Mac path and a new full local
destination filename, then click **Receive file**. The local destination folder
must exist; existing local files are preserved.

Transfers use Apple's native `0x22` file messages inside the existing authenticated
Screen Sharing connection. No SSH, additional account or Mac companion is used.
This path is experimental: normal authenticated interoperability with patched
macOS and High Performance mode has **not** been live-validated. Offline tests
exercise the wire codec, streaming and failure handling; they do not establish
Mac compatibility. The client reports completion only after a matching native
completion reply. Unsupported replies or missing confirmation stop the transfer.

The first version handles one regular file at a time, smaller than 4 GiB. It
does not implement folders, file clipboard synchronization, Finder destination
discovery, resource forks or resumable copies. A dropped local file selects the
upload source; it does not automatically write to the Mac. Downloads are staged
locally until validated completion. **Cancel and disconnect** closes the session
because the native cancel exchange is still unverified; partial remote files can
remain after cancellation or failure. Check the destination before retrying.

See the [protocol research](docs/FILE_TRANSFER_RESEARCH.md) and
[implementation plan](docs/FILE_TRANSFER_PLAN.md) for provenance and remaining
interoperability work.

## Roadmap

- [ ] Replace unmaintained transitive `paste` and `ttf-parser` dependencies through
  compatible upstream upgrades; see the dependency notes in [SECURITY.md](SECURITY.md).

- [ ] **Remote audio playback:** play the Mac's system audio through the Windows
  client, including YouTube on the Mac mini. Done (experimental): authenticated
  audio reception, AAC-ELD core decoding, bounded playback buffering, and
  mute/volume controls. Still open: full-band decoding (low-delay SBR) and a
  measured audio/video synchronization check. Validate audible YouTube
  playback, synchronization, and clean audio shutdown/restart on disconnect and
  reconnect using an authorized live session. Tracked in
  [#39](https://github.com/ossmalaysia/macvnc/issues/39).

## Architecture

| Crate | Responsibility |
|---|---|
| `hp-protocol` | Apple type-30 authentication, chained encrypted control records, HP offer/answer and input messages |
| `hp-media` | SRTP authentication/replay checks, RTP/FU assembly, shared HEVC decoder and negotiated-size compositing |
| `macvnc-app` | Native egui UI, OS credential storage, session lifecycle and bounded latest-frame delivery |

The HP offer requests one complete HEVC picture per frame. Multi-tile offers
produced visible corruption in live testing and are not the default. The media
layer retains band-compositing support and crops to negotiated display dimensions.
The UI displays a rolling count of frame submissions, excluding idle redraws;
this is not a measurement of the monitor's actual scanout or input latency.

## Validation

```powershell
cargo fmt --all --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p hp-media --test native_decode -- --ignored
cargo run -p macvnc-app -- --smoke-ui
```

The native decoder test requires the FFmpeg DLL directory above and uses an
included synthetic HEVC image. Live validation uses only a configured, authorized
Mac; do not store desktop captures or credentials in the repository.

For an authorized saved profile, `macvnc-app.exe --live-smoke 120
--simulate-video-loss --report <path>` checks recovery after deliberately omitting
one authenticated video fragment. `MACVNC_DIAGNOSTICS_PATH` optionally writes
aggregate counters every five seconds; it never includes credentials or pictures.

## Legacy reference

For contributions and safe bug reports, see [CONTRIBUTING.md](CONTRIBUTING.md).

Native validation uses the Rust workspace commands above.

See [AGENTS.md](AGENTS.md), [Rust guidance](rust/AGENTS.md) and
[SECURITY.md](SECURITY.md). The original MIT license is retained; the native HP crates and
the combined native executable are supplied under AGPL-3.0-or-later. FFmpeg and
other dependencies retain their own licenses. See [licenses and provenance](docs/THIRD_PARTY.md).
