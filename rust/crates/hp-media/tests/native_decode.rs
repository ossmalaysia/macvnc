use hp_media::{AccessUnit, DecoderBackend, HardwareDecode, HevcDecoder};
/// Explicitly invoked when FFmpeg 7 or 8 is installed. Synthetic fixture only.
#[test]
#[ignore = "requires FFmpeg 7 or 8 shared libraries in MACVNC_FFMPEG_DIR"]
fn decodes_hevc_444_and_preserves_pts() {
    let mut decoder = HevcDecoder::new().unwrap();
    let data = include_bytes!("fixtures/red-64x48.hevc").to_vec();
    let frames = decoder
        .decode(&AccessUnit {
            generation: 0,
            loss_epoch: 0,
            data,
            tile: 2,
            pts: 42,
            rtp_timestamp: 0,
            donl: 0,
            key: true,
        })
        .unwrap();
    assert_eq!(frames.len(), 1, "low-delay decoder must emit immediately");
    let f = &frames[0];
    assert_eq!(f.tile, 2);
    assert_eq!(f.pts, 42);
    assert_eq!((f.frame.width, f.frame.height), (64, 48));
    assert_eq!(f.frame.pixels.len(), 64 * 48 * 4);
    for px in f.frame.pixels.as_chunks::<4>().0 {
        assert!(px[0] > 230 && px[1] < 20 && px[2] < 20);
        assert_eq!(px[3], 255);
    }
}

#[test]
#[ignore = "requires FFmpeg 7 or 8 shared libraries in MACVNC_FFMPEG_DIR"]
fn missing_reference_is_counted_even_when_decoder_emits_a_frame() {
    let data = include_bytes!("fixtures/reference-chain-64x48.hevc");
    let starts: Vec<_> = data
        .windows(6)
        .enumerate()
        .filter(|(_, b)| b[..4] == [0, 0, 0, 1] && b[4] >> 1 & 63 == 35)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(starts.len(), 3);
    let mut d = HevcDecoder::new().unwrap();
    let au = |data: Vec<u8>, pts, key| AccessUnit {
        generation: 0,
        loss_epoch: 0,
        data,
        tile: 0,
        pts,
        rtp_timestamp: 0,
        donl: 0,
        key,
    };
    let first = d
        .decode(&au(data[starts[0]..starts[1]].to_vec(), 0, true))
        .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(d.take_reference_errors(), 0);
    // Omit the middle reference picture, simulating a completely lost AU.
    let concealed = d.decode(&au(data[starts[2]..].to_vec(), 2, false)).unwrap();
    // FFmpeg 7 conceals and reports success; FFmpeg 8 drops the picture. Both
    // must still raise the missing-reference counter that drives recovery.
    let expected = if d.ffmpeg_release() >= 8 { 0 } else { 1 };
    assert_eq!(concealed.len(), expected, "FFmpeg {}", d.ffmpeg_release());
    assert!(
        d.take_reference_errors() > 0,
        "concealment must trigger recovery telemetry"
    );
    assert_eq!(
        d.take_reference_errors(),
        0,
        "counter is drained exactly once"
    );
}

#[test]
#[ignore = "requires FFmpeg 7 or 8 shared libraries in MACVNC_FFMPEG_DIR"]
fn multiple_slices_survive_rtp_assembly_and_match_direct_native_decode() {
    use hp_media::{Depacketizer, RtpPacket};
    let bytes = include_bytes!("fixtures/two-slices-128x128.hevc");
    let mut positions = vec![];
    let mut i = 0;
    while i + 3 < bytes.len() {
        let prefix = if bytes[i..].starts_with(&[0, 0, 0, 1]) {
            4
        } else if bytes[i..].starts_with(&[0, 0, 1]) {
            3
        } else {
            0
        };
        if prefix > 0 {
            positions.push((i, i + prefix));
            i += prefix;
        } else {
            i += 1;
        }
    }
    let nals: Vec<_> = positions
        .iter()
        .enumerate()
        .map(|(i, (_, start))| {
            &bytes[*start..positions.get(i + 1).map_or(bytes.len(), |(p, _)| *p)]
        })
        .collect();
    let vcl: Vec<_> = nals
        .iter()
        .copied()
        .filter(|n| n[0] >> 1 & 63 <= 31)
        .collect();
    assert_eq!(vcl.len(), 2);
    assert_ne!(vcl[0][2] & 128, 0);
    assert_eq!(vcl[1][2] & 128, 0);
    let mut aggregation = vec![96, 1];
    for nal in nals
        .iter()
        .filter(|n| (32..=34).contains(&(n[0] >> 1 & 63)))
    {
        aggregation.extend_from_slice(&(nal.len() as u16).to_be_bytes());
        aggregation.extend_from_slice(nal);
    }
    let mut depay = Depacketizer::new(1);
    depay.push(
        RtpPacket {
            ssrc: 1,
            seq: 0,
            timestamp: 0,
            marker: false,
            pt: 96,
            payload: aggregation,
        },
        0,
    );
    for (i, nal) in vcl.iter().enumerate() {
        depay.push(
            RtpPacket {
                ssrc: 1,
                seq: i as u16 + 1,
                timestamp: 0,
                marker: i + 1 == vcl.len(),
                pt: 96,
                payload: nal.to_vec(),
            },
            0,
        );
    }
    let units = depay.poll(30);
    assert_eq!(units.len(), 1);
    let mut wire_decoder = HevcDecoder::new().unwrap();
    let wire = wire_decoder.decode(&units[0]).unwrap();
    assert_eq!(wire.len(), 1);
    let mut direct_decoder = HevcDecoder::new().unwrap();
    let direct = direct_decoder
        .decode(&AccessUnit {
            generation: 0,
            loss_epoch: 0,
            data: bytes.to_vec(),
            tile: 0,
            pts: 0,
            rtp_timestamp: 0,
            donl: 0,
            key: true,
        })
        .unwrap();
    assert_eq!(direct.len(), 1);
    assert_eq!(
        wire[0].frame.pixels, direct[0].frame.pixels,
        "dropping the non-first slice corrupts the lower band"
    );
    assert_eq!(wire_decoder.take_reference_errors(), 0);
    assert_eq!(wire_decoder.take_decode_errors(), 0);
}

#[test]
#[ignore = "requires FFmpeg 7 or 8 shared libraries in MACVNC_FFMPEG_DIR"]
fn malformed_parameter_set_reports_non_reference_decoder_error() {
    let mut decoder = HevcDecoder::new().unwrap();
    let _ = decoder.decode(&AccessUnit {
        generation: 0,
        loss_epoch: 0,
        data: vec![0, 0, 0, 1, 66, 1, 0],
        tile: 0,
        pts: 0,
        rtp_timestamp: 0,
        donl: 0,
        key: true,
    });
    assert!(decoder.take_decode_errors() > 0);
    assert_eq!(decoder.take_decode_errors(), 0);
    assert_eq!(decoder.take_reference_errors(), 0);
}

/// Opens NVDEC, or returns None on a machine without the NVIDIA driver (CI
/// runners), so `--ignored` runs stay green there. Set MACVNC_REQUIRE_NVDEC=1
/// on a GPU machine to make a missing driver fail instead of skip.
fn nvdec_or_skip() -> Option<HevcDecoder> {
    let decoder = HevcDecoder::open(HardwareDecode::Nvdec).unwrap();
    if decoder.backend() == DecoderBackend::Nvdec {
        return Some(decoder);
    }
    let reason = decoder.fallback_reason().unwrap_or_default().to_owned();
    let required = std::env::var_os("MACVNC_REQUIRE_NVDEC").is_some_and(|v| v == "1");
    assert!(
        !required && reason.starts_with("NVIDIA driver library"),
        "NVDEC fell back: {reason}"
    );
    eprintln!("skipped: {reason}");
    None
}

fn key_unit(data: Vec<u8>, tile: usize, pts: i64) -> AccessUnit {
    AccessUnit {
        generation: 0,
        loss_epoch: 0,
        data,
        tile,
        pts,
        rtp_timestamp: 0,
        donl: 0,
        key: true,
    }
}

/// Synthetic 256x192 red HEVC Rext 4:4:4 picture encoded locally with
/// FFmpeg hevc_nvenc. It contains no desktop content.
#[test]
#[ignore = "requires an NVIDIA GPU and an FFmpeg build with hevc_cuvid"]
fn nvdec_decodes_hevc_444_and_preserves_pts() {
    let Some(mut decoder) = nvdec_or_skip() else {
        return;
    };
    let data = include_bytes!("fixtures/red-256x192-nvenc.hevc").to_vec();
    let frames = decoder.decode(&key_unit(data, 3, 77)).unwrap();
    assert_eq!(
        frames.len(),
        1,
        "the end-of-picture trailer must make cuvid emit without the next AU"
    );
    let again = decoder
        .decode(&key_unit(
            include_bytes!("fixtures/red-256x192-nvenc.hevc").to_vec(),
            3,
            78,
        ))
        .unwrap();
    assert_eq!(again.iter().map(|t| t.pts).collect::<Vec<_>>(), [78]);
    let f = &frames[0];
    assert_eq!((f.tile, f.pts), (3, 77));
    assert_eq!((f.frame.width, f.frame.height), (256, 192));
    for px in f.frame.pixels.as_chunks::<4>().0 {
        assert!(px[0] > 230 && px[1] < 20 && px[2] < 20, "{px:?}");
        assert_eq!(px[3], 255);
    }
    assert_eq!(decoder.take_decode_errors(), 0);
}

/// NVDEC rejects HEVC pictures narrower or shorter than 144 pixels. This is
/// why the backend needs a runtime fallback and not only an open-time one.
#[test]
#[ignore = "requires an NVIDIA GPU and an FFmpeg build with hevc_cuvid"]
fn nvdec_reports_pictures_below_its_minimum_size() {
    let Some(mut decoder) = nvdec_or_skip() else {
        return;
    };
    let data = include_bytes!("fixtures/two-slices-128x128.hevc").to_vec();
    let result = decoder.decode(&key_unit(data, 0, 0));
    let errors = decoder.take_decode_errors();
    assert!(
        result.is_err() || errors > 0,
        "a 128x128 picture must surface as a decoder failure"
    );
}

/// The AAC-ELD core configuration must open in the LGPL FFmpeg build. Real
/// Apple audio is not committed; a synthetic ELD fixture is tracked in #39.
#[test]
#[ignore = "requires FFmpeg 7 or 8 shared libraries in MACVNC_FFMPEG_DIR"]
fn aac_eld_core_decoder_opens_and_handles_silence_and_garbage() {
    use hp_media::audio::{AacEldDecoder, CHANNELS, FRAME_SAMPLES};
    let mut decoder = AacEldDecoder::new().expect("FFmpeg must accept the ELD core configuration");
    assert!(matches!(decoder.ffmpeg_release(), 7 | 8));
    let silence = decoder.decode(&[0, 0, 0, 0]).unwrap();
    assert_eq!(silence.len(), FRAME_SAMPLES * CHANNELS);
    assert!(silence.iter().all(|s| *s == 0.0));
    // Random bytes must fail cleanly or decode to bounded samples, never panic.
    let mut state = 0x2545_f491_u32;
    for _ in 0..64 {
        let noise: Vec<u8> = (0..40)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        if let Ok(pcm) = decoder.decode(&noise) {
            assert!(pcm.len() <= 4 * FRAME_SAMPLES * CHANNELS);
            assert!(pcm.iter().all(|s| s.is_finite() && s.abs() <= 1.0));
        }
    }
    assert!(decoder.decode(&[]).is_err());
    assert!(decoder.decode(&vec![1; 4096]).is_err());
}

#[test]
#[ignore = "requires FFmpeg 7 or 8 shared libraries in MACVNC_FFMPEG_DIR"]
fn software_preference_never_opens_hardware() {
    let decoder = HevcDecoder::open(HardwareDecode::Off).unwrap();
    assert_eq!(decoder.backend(), DecoderBackend::Software);
    assert!(decoder.fallback_reason().is_none());
    assert!(matches!(decoder.ffmpeg_release(), 7 | 8));
}
