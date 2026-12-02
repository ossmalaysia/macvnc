# Remote audio plan (issue #39)

Play the Mac's system audio in the Windows client.

## Protocol facts

| Item | Value | Source |
|---|---|---|
| Switch | Audio offer field 4 (requested bitrate): 24191 = on, 1000 = off | iShareScreen `offers.py`, Apple's own viewer sends 24191 |
| Transport | UDP 5900 (`control_socket`), multiplexed with RTCP | iShareScreen `session.py` |
| RTP | Payload type 101, about 100 packets per second | iShareScreen `session.py` |
| Keys | Offer +0x24 = viewer → Mac (heartbeat), +0x52 = Mac → viewer | iShareScreen RFC §10.3 |
| Codec | AAC-ELD, low-delay SBR, 48 kHz stereo, 480 samples (10 ms) per packet, no AU headers; 4 zero bytes = silence | iShareScreen `aac_eld.py` |

## Decoder decision

FFmpeg rejects low-delay SBR (`decode_eld_specific_config` returns
`AVERROR_PATCHWELCOME`, checked on master 2026-11-12). The Media Foundation AAC
decoder supports only AAC-LC and HE-AAC. libfdk-aac decodes it, but its license
is not GPL-compatible, so this AGPL app cannot bundle it.

Phase 1 (this change) decodes the **AAC-ELD core** with the bundled LGPL FFmpeg:
Apple's configuration with `ldSbrPresentFlag` cleared. FFmpeg's ELD frame
decoder skips the bits after the core, where the SBR data is. The sound is
complete but band-limited (no content above the SBR crossover).

Later options for full band:

1. Optional user-supplied `libfdk-aac-2.dll` (not shipped).
2. A Rust low-delay SBR decoder, or a patch to FFmpeg.

`AacEldDecoder` is the only component that knows how audio is decoded.

## Pipeline

1. The session thread copies PT 101 datagrams from UDP 5900 into a 64-packet
   queue (`try_send`, never blocks video).
2. The audio thread checks SRTP (audio receive key, replay window), plays one
   RTP source (SSRC) at a time (`SourceSelector`: the first source plays until
   it is silent for 300 ms; other sources are counted and skipped), orders by
   sequence number (late packets dropped, up to 5 lost packets filled with
   silence), and decodes.
3. `PlayoutBuffer` starts playback at 60 ms and cuts back to 60 ms above 250 ms.
4. The WASAPI callback (`cpal`, shared mode, device rate and channel count)
   resamples linearly from 48 kHz and applies mute and volume.
5. Disconnect drops the pipeline: the queue closes, the thread ends, the
   stream stops. Each connection starts a new pipeline.

## Validation

Offline (done): unit tests for the offer switch and key layout, configuration
bits, sequence tracking, playout bounds, resampler and controls; the native test
opens the AAC-ELD core decoder on FFmpeg 7.1.5 and 8.1.3 and feeds silence and
random bytes.

Still to do:

- [ ] Synthetic fixture: `afconvert -f m4af -d aacf@48000` of a `say` phrase
      on a Mac, raw access units extracted, decoded by the native test. Confirms
      the core-only decode offline.
- [x] Authorized live session with YouTube (v0.1.15 candidate): audible
      playback, 0 decode errors. The first run dropped 36 % of packets as late
      because two RTP sources shared one sequence check; `SourceSelector` fixes
      it, not yet confirmed live.
- [ ] Repeat the live session after the `SourceSelector` fix; diagnostics
      `audio.decoded_frames` near 100 per second, `decode_errors` near 0,
      `underruns` and `dropped_frames` stable; video fps the same with audio
      on and off.
- [ ] Disconnect and reconnect: audio stops and restarts.
- [ ] Measured audio delay and A/V drift.
