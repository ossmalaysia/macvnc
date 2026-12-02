# Learnings

Rules learned from building, releasing and running MacVNC, so agents (and humans) don't repeat mistakes.
This file is a compact summary; the dated history lives in git (`git log -p docs/LEARNINGS.md`).

**Adding a lesson:** add one short rule bullet to the matching section (`rule — why`), or sharpen an
existing bullet instead of adding a near-duplicate. No dated stories, no "no new lessons" filler.
Claude Code hooks enforce the loop (`.claude/settings.json`): a failed tool call or a CI log read
injects a reminder to record its lesson here, and a Stop hook blocks finishing a code-changing turn
until this file changes. Promote anything that changes _how_ agents work into AGENTS.md.

## UI

- Anything on the connect screen must sit inside its `ScrollArea`: the window is resizable and a
  short laptop screen otherwise hides Connect below the edge with no way to reach it.

## Network discovery

- Find Macs with legacy-unicast mDNS (query from an ephemeral port, replies come back unicast):
  no UDP 5353 listener, no Bonjour install, no inbound firewall rule. Send from one socket per
  IPv4 interface with `IP_MULTICAST_IF` — the default multicast route on Windows is often a
  Hyper-V/WSL/VPN adapter. `_device-info._tcp` has no PTR; ask for `<name>._device-info._tcp` TXT.
- Prove discovery without a Mac using Avahi in a Linux container (`dbus-daemon --system --fork`,
  `avahi-daemon -D`, `avahi-publish -s NAME _rfb._tcp 5900`, then the ignored `scan_local_network`
  test). Lock real responder output in as hex fixtures (`AVAHI_*` in `discovery/mod.rs`) rather than
  running a responder in CI. Avahi answers legacy-unicast queries with TTL 10 and sends no
  device-info until asked.

## Input and keyboard

- egui merges left/right Ctrl and drops the Windows key on Windows; read the sides with
  `GetKeyState(VK_LCONTROL/VK_RCONTROL/VK_LWIN/VK_RWIN)` and keep egui's combined `ctrl` flag
  authoritative — a stale side reading must never latch a modifier on the Mac.
- egui turns Ctrl+C/X/V into `Event::Copy/Cut/Paste` and swallows the letter key; any shortcut that
  must reach the Mac as a key (Control-C in Terminal) has to be rebuilt from those events.
- egui eats Ctrl +, − and 0 for its own zoom unless `options.zoom_with_keyboard = false`.
- Verify a user's "it still doesn't work" (or "no improvement") against the build they ran first —
  check the connected process path and which diagnostics file is updating; identical window titles
  hide a second test copy: a fix on a PR branch is
  not in any installed release (v0.1.8 had no updater, so it never received later fixes).

## Apple protocol

- Configure both Windows HP UDP sockets before probing — early ICMP port-unreachable replies
  can otherwise abort media reception before the Mac opens its listeners.

- Mac → viewer clipboard: send `0x15` (cmd 1) once, fetch with an **8-byte** `0x0b` on a `0x14`
  status-2 notice (9 bytes desynchronises the Mac's parser), and reassemble `0x1f` across records —
  continuation records carry no type byte, so route them before the file/metadata decoders.
- Apple's pasteboard zlib stream ends with a sync flush and no final block: inflate with
  `FlushDecompress::Sync`, not a read-to-end decoder that expects `StreamEnd`.
- A malformed or oversized optional message (clipboard) is skipped, never a session error; skip an
  oversized multi-record message byte-for-byte without buffering it.
- Mid-session resize is the connect-time `0x1d` display configuration sent again (dynamic flag,
  type 4, reserved 7); the Mac answers with a new layout and the existing re-offer path rebuilds
  the stream. Debounce window drags (settle 0.5 s, ≥32 px, ≥2.5 s apart): each request restarts
  the Mac's encoder.

## Build, CI and dependencies

- CI's Rust/Clippy can be newer than the local toolchain (1.99 vs 1.97 flagged
  `chunks_exact_to_as_chunks`); prefer `as_chunks::<N>()` and expect new lints to appear only in CI.
- Windows-only code (`#[cfg(windows)]`, FFI) is not compiled by Linux checks: run
  `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings` (mingw-w64) before pushing.
- The Linux synthetic UI check (`--smoke-ui` under `xvfb-run`) needs `libxkbcommon-x11-0`; without
  it winit panics before the app starts — install it rather than reading that as a regression.
- `cargo audit` failures come from `Cargo.lock`, so they fail on `main` too; fix them by upgrading
  (`zip` 4→9 changed `ZipFile::name()` to return `Result`), not by waiting. If
  `cargo update -p <crate>` reports "Locking 0 packages", use `--precise <fixed version>`.
- Major RustCrypto/rand Dependabot bumps fail to compile and need code changes, not a merge:
  `aes` 0.9 (`cipher` 0.5) renamed `BlockEncrypt`/`BlockDecrypt` to `BlockCipherEncrypt`/`Decrypt`
  and swapped `GenericArray` for `hybrid-array` (`(&mut [u8; 16]).into()`); `rand` 0.10 replaced
  `OsRng` with the fallible `rngs::SysRng` (`TryRng::try_fill_bytes`, so return the error, don't panic).
- Windows arm64 builds run natively on the `windows-11-arm` runner (tests and the HEVC decode test
  included); FFmpeg is loaded at runtime, so only the bundled DLLs differ. `package-rust.ps1` picks
  the FFmpeg archive from the exe's PE machine (`0x8664`/`0xAA64`) — never from a flag that can drift.
  The in-app updater is x64-only, so arm64 needs its own release/updater work before shipping.
- Keep `hp-media` on `aes` 0.8 until `ctr` moves to `cipher` 0.5 — the SRTP CTR mode is pinned to it.
- FFmpeg's `hevc_cuvid` holds every picture until the next access unit (no `CUVID_PKT_ENDOFPICTURE`,
  n7.1 to master); end each NVDEC packet with two AUD NALs — one trailing AUD is not enough, the
  parser only finishes a NAL at the next start code. Test NVDEC with one AU, not a stream.
- FFmpeg 8 removed `AVFrame.key_frame`; `pts` keeps offset 136 on 64-bit only through padding, so
  keep one `#[repr(C)]` prefix per release with `offset_of!` checks. FFmpeg 8 drops a concealed
  missing-reference picture that FFmpeg 7 emits; assert the counter, not the frame count.
- NVDEC rejects HEVC under 144 px per axis, so the existing 64x48/128x128 fixtures cannot test
  it; make synthetic 4:4:4 fixtures with `hevc_nvenc -profile:v rext -pix_fmt yuv444p`.
- CI runs `native_decode -- --ignored` on GPU-less runners: hardware tests must skip when the
  driver DLL is absent (`MACVNC_REQUIRE_NVDEC=1` turns the skip into a failure on a GPU machine).
- Git Bash rewrites `rev:path/with/slashes` arguments (`git show origin/main:.github/…` fails as
  `origin\main;.github\…`); set `MSYS_NO_PATHCONV=1` for such commands.
- Cargo is not on the Bash PATH on the Windows dev machine; call `~/.cargo/bin/cargo.exe`. Its
  build output goes to the repository-root `target/`, not `rust/target/` — check `cargo metadata`.
- Run `package-rust.ps1` with `pwsh`, not Windows PowerShell 5: under `$ErrorActionPreference='Stop'`
  PowerShell 5 turns `cargo vendor`'s stderr progress into a terminating `NativeCommandError`.
- macOS can run the workspace tests and clippy; a failed rustup install leaves a half-written
  `~/.rustup/toolchains/stable-*` that conflicts on `cargo-fmt` — move it aside and reinstall.

- `--smoke-ui` only renders the synthetic remote view, never the connect form; use
  `--smoke-ui-form` (synthetic nearby Macs) for connect-screen changes. Under `xvfb-run`,
  `xdotool windowsize` plus `import -window root` gives a resize/scroll screenshot.
- egui is pinned at 0.31: `Button::selectable`/`right_text` don't exist yet — use
  `Button::new(..).selected(..).shortcut_text(..)`. Check the pinned version's API, not the latest docs.
- SonarCloud flags any function above cognitive complexity 30 as CRITICAL even when the gate
  passes; split nested FFI list walks (buffer call / list walk / per-entry helper) up front.
  Read its findings via `sonarcloud.io/api/issues/search?componentKeys=ossmalaysia_macvnc&pullRequest=N`.
- The Windows clippy check needs `gcc-mingw-w64-x86-64` (ring's build script); in a fresh Linux
  container install it with apt before reading a ring build failure as a code problem.

## Media performance

- Diagnose live lag from two diagnostics snapshots: if `decoded_tiles`/s keeps up with
  `access_units`/s but `composed_updates`/s is far lower and one thread is near 100%, the cost is
  after decode (swscale, RGBA copies, snapshot scans on the session thread), not the decoder — NVDEC
  does not help there. Rising `dropped`/`suppressed_pictures` then follow from the busy receive loop.
- Apple HP audio is AAC-ELD with low-delay SBR (PT 101, port 5900). FFmpeg (master, 2026-11) rejects
  LD-SBR with `AVERROR_PATCHWELCOME` and the Media Foundation AAC decoder has no ELD, so neither
  decodes it full-band; check the codec before planning a decoder.

## Installer and releases

- Windows makensis does not expand `${SOURCE}/*.*` after a Windows path; Linux makensis needs `/`.
  Use the host separator (`NSIS_WIN32_MAKENSIS`) for `File` wildcards only.
- Official Windows NSIS ships only the x86 stub; build a `/DAMD64` installer with Linux makensis to
  test silent install/uninstall under 64-bit Wine (`wine setup.exe /S`).
- The per-user installer keeps the install folder writable so the verified in-place updater covers
  installed copies; refresh the HKCU uninstall `DisplayVersion` only when `InstallLocation` matches.
- Release with **Actions → Release (approved)** (version typed twice) after the version bump merges;
  a tag created with `GITHUB_TOKEN` does not trigger `on: push: tags`, so the workflow dispatches
  `release.yml` itself. Agents in this environment cannot push tags or approve the
  `github-release` environment — the owner approves publishing.
- `main` requires an approving review and the PR author cannot approve; an agent-opened PR is
  authored by the owner, so hand the merge to the owner (`gh pr merge --squash --admin`) — never
  bypass the rule with `--admin` yourself.
- Actions allow only selected actions with SHA pins (`efb3536…` for `softprops/action-gh-release`);
  a Dependabot pin bump of a non-GitHub action makes `release.yml` fail with `startup_failure` (0 jobs)
  at release time, not in PR CI. The allowlist is set at the ossmalaysia org level (the repo API returns
  409): add the new SHA there, keeping old pins, when merging such a bump.
- After a squash merge, restart the branch from `origin/main` and reconnect it with
  `git merge -s ours origin/<branch>` instead of force-pushing (force-push is blocked).
- Check a published release end to end: assets present, `SHA256SUMS.txt` matches the downloaded
  installer (the file has CRLF endings: strip `\r` before `sha256sum -c`, or compare with the asset
  `digest` from `gh release view --json assets`), and `package::parse_release` offers it to the
  previous version.
- Audio on UDP 5900 can carry more than one RTP source (SSRC). One sequence tracker across
  sources reads the other source's numbers as "late" and drops good packets (36 % in the first
  live run): select and track one SSRC, and count the others in diagnostics.
- In the REPL's Git Bash, `cargo` is not on `PATH`: call `"/c/Users/<user>/.cargo/bin/cargo.exe"`
  from `cd /d/dev/vnc-client`. Bringing a WIP branch up to date with `git stash -u`,
  `git merge --ff-only origin/main`, `git stash pop` leaves the files staged after a conflict:
  resolve, then `git reset`, and drop the stash only after the build passes.
