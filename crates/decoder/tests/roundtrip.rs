//! Cross-crate encoder/decoder roundtrip tests for the LZ4 delta codec.

use screenshare_core::codec::{CodecKind, EncodedFrame, VideoDecoder, VideoEncoder};
use screenshare_core::frame::{PixelFormat, RawFrame};
use screenshare_decoder::Lz4DeltaDecoder;
use screenshare_encoder::Lz4DeltaEncoder;

/// Deterministic pseudo-random frame (xorshift; no rand dependency).
fn random_frame(width: u32, height: u32, seed: u64) -> RawFrame {
    let stride = width as usize * 4;
    let mut data = vec![0u8; stride * height as usize];
    let mut state = seed | 1;
    for b in &mut data {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = state as u8;
    }
    RawFrame {
        width,
        height,
        format: PixelFormat::Bgra8,
        stride,
        data,
        timestamp_us: 0,
    }
}

fn assert_pixel_exact(decoded: &RawFrame, expected: &RawFrame) {
    assert_eq!(decoded.width, expected.width);
    assert_eq!(decoded.height, expected.height);
    assert_eq!(decoded.stride, decoded.width as usize * 4);
    assert_eq!(decoded.data, expected.to_packed());
}

#[test]
fn keyframe_roundtrip_pixel_exact() {
    let mut enc = Lz4DeltaEncoder::new();
    let mut dec = Lz4DeltaDecoder::new();
    let frame = random_frame(64, 48, 0xDEADBEEF);

    let encoded = enc.encode(&frame, false).unwrap();
    assert!(encoded.keyframe);
    assert_eq!(encoded.codec, CodecKind::Lz4Delta);

    let decoded = dec.decode(&encoded).unwrap().expect("keyframe must decode");
    assert_pixel_exact(&decoded, &frame);
}

#[test]
fn delta_chain_ten_frames_pixel_exact() {
    let mut enc = Lz4DeltaEncoder::new();
    let mut dec = Lz4DeltaDecoder::new();

    let mut frame = random_frame(64, 48, 42);
    let mut last_decoded = None;
    for i in 0..10u32 {
        // Small mutation each frame: scribble a moving 8x8 block.
        let x0 = (i as usize * 5) % 56;
        let y0 = (i as usize * 3) % 40;
        for y in y0..y0 + 8 {
            for x in x0..x0 + 8 {
                let off = y * frame.stride + x * 4;
                frame.data[off] = frame.data[off].wrapping_add(i as u8 + 1);
                frame.data[off + 2] ^= 0x5A;
            }
        }

        let encoded = enc.encode(&frame, false).unwrap();
        assert_eq!(encoded.keyframe, i == 0);
        assert_eq!(encoded.sequence, i);
        let decoded = dec.decode(&encoded).unwrap().expect("frame must decode");
        assert_pixel_exact(&decoded, &frame);
        last_decoded = Some(decoded);
    }
    assert_pixel_exact(&last_decoded.unwrap(), &frame);
}

#[test]
fn force_keyframe_decodes_standalone() {
    let mut enc = Lz4DeltaEncoder::new();
    enc.encode(&random_frame(32, 32, 1), false).unwrap();
    enc.encode(&random_frame(32, 32, 2), false).unwrap();

    let frame = random_frame(32, 32, 3);
    let forced = enc.encode(&frame, true).unwrap();
    assert!(forced.keyframe);

    // A brand-new decoder with no state must reconstruct it.
    let mut fresh = Lz4DeltaDecoder::new();
    let decoded = fresh
        .decode(&forced)
        .unwrap()
        .expect("keyframe must decode");
    assert_pixel_exact(&decoded, &frame);
}

#[test]
fn dimension_change_forces_keyframe_and_decodes() {
    let mut enc = Lz4DeltaEncoder::new();
    let mut dec = Lz4DeltaDecoder::new();

    let first = random_frame(64, 48, 7);
    dec.decode(&enc.encode(&first, false).unwrap()).unwrap();

    let resized = random_frame(32, 24, 8);
    let encoded = enc.encode(&resized, false).unwrap();
    assert!(encoded.keyframe, "dimension change must force a keyframe");
    let decoded = dec.decode(&encoded).unwrap().expect("keyframe must decode");
    assert_pixel_exact(&decoded, &resized);
}

#[test]
fn delta_without_reference_returns_none() {
    let mut enc = Lz4DeltaEncoder::new();
    enc.encode(&random_frame(32, 32, 1), false).unwrap();
    let delta = enc.encode(&random_frame(32, 32, 2), false).unwrap();
    assert!(!delta.keyframe);

    let mut dec = Lz4DeltaDecoder::new();
    assert!(dec.decode(&delta).unwrap().is_none());
}

#[test]
fn delta_after_dimension_mismatch_returns_none() {
    let mut enc = Lz4DeltaEncoder::new();
    let mut dec = Lz4DeltaDecoder::new();

    // Decoder holds a 16x16 reference.
    let mut other = Lz4DeltaEncoder::new();
    let key = other.encode(&random_frame(16, 16, 5), false).unwrap();
    dec.decode(&key).unwrap().unwrap();

    // A 32x32 delta cannot apply to it.
    enc.encode(&random_frame(32, 32, 1), false).unwrap();
    let delta = enc.encode(&random_frame(32, 32, 2), false).unwrap();
    assert!(!delta.keyframe);
    assert!(dec.decode(&delta).unwrap().is_none());
}

#[test]
fn corrupted_payload_errors_without_panic() {
    let mut enc = Lz4DeltaEncoder::new();
    let frame = random_frame(32, 32, 9);
    let good = enc.encode(&frame, false).unwrap();

    // Truncated below the size prefix.
    let mut truncated = good.clone();
    truncated.data.truncate(2);
    assert!(Lz4DeltaDecoder::new().decode(&truncated).is_err());

    // Hostile size prefix (~4 GB) must be rejected before allocation.
    let mut oversized = good.clone();
    oversized.data[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(Lz4DeltaDecoder::new().decode(&oversized).is_err());

    // Garbage compressed body.
    let mut garbage = good.clone();
    for b in &mut garbage.data[4..] {
        *b = 0xFF;
    }
    assert!(Lz4DeltaDecoder::new().decode(&garbage).is_err());

    // Valid LZ4 whose decompressed size disagrees with the dimensions.
    let wrong_size = EncodedFrame {
        codec: CodecKind::Lz4Delta,
        sequence: 0,
        keyframe: true,
        width: 32,
        height: 32,
        data: lz4_flex::compress_prepend_size(&[0u8; 16]),
    };
    assert!(Lz4DeltaDecoder::new().decode(&wrong_size).is_err());
}

#[test]
fn padded_stride_roundtrips_to_packed_content() {
    let width = 30u32;
    let height = 20u32;
    let row_bytes = width as usize * 4;
    let stride = row_bytes + 24; // padded rows, as DXGI often produces
    let mut data = vec![0xEEu8; stride * height as usize]; // padding = 0xEE garbage
    for y in 0..height as usize {
        for i in 0..row_bytes {
            data[y * stride + i] = ((y * 131 + i * 7) % 251) as u8;
        }
    }
    let frame = RawFrame {
        width,
        height,
        format: PixelFormat::Bgra8,
        stride,
        data,
        timestamp_us: 123,
    };

    let mut enc = Lz4DeltaEncoder::new();
    let mut dec = Lz4DeltaDecoder::new();
    let decoded = dec
        .decode(&enc.encode(&frame, false).unwrap())
        .unwrap()
        .expect("keyframe must decode");

    assert_eq!(decoded.stride, row_bytes, "decoder output must be packed");
    assert_pixel_exact(&decoded, &frame);
}

#[test]
fn unchanged_frame_delta_is_dramatically_smaller_than_keyframe() {
    let mut enc = Lz4DeltaEncoder::new();
    let frame = random_frame(640, 480, 0xC0FFEE); // incompressible content

    let key = enc.encode(&frame, false).unwrap();
    let delta = enc.encode(&frame, false).unwrap();
    assert!(key.keyframe);
    assert!(!delta.keyframe);

    println!(
        "keyframe: {} bytes, unchanged-frame delta: {} bytes ({}x smaller), raw frame: {} bytes",
        key.data.len(),
        delta.data.len(),
        key.data.len() / delta.data.len().max(1),
        frame.data.len()
    );
    assert!(
        delta.data.len() * 100 < key.data.len(),
        "delta ({}) should be >100x smaller than keyframe ({})",
        delta.data.len(),
        key.data.len()
    );
}
