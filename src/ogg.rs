//! Minimal Ogg/Opus muxer for raw Opus packets pulled off the device.

const OPUS_SAMPLE_RATE: u32 = 48_000;
const PRE_SKIP: u16 = 312;
const PAGES_PER_FRAME_BATCH: usize = 10;
const OGG_BOS: u8 = 0x02;
const OGG_EOS: u8 = 0x04;

/// Samples contained in one Opus packet, derived from its TOC byte (RFC 6716 §3.1).
pub fn packet_samples(packet: &[u8]) -> u32 {
    if packet.is_empty() {
        return 0;
    }
    let toc = packet[0];
    let config = toc >> 3;
    let per_frame_ms: f32 = match config {
        0..=3 => [10.0, 20.0, 40.0, 60.0][(config - 0) as usize % 4],
        4..=7 => [10.0, 20.0, 40.0, 60.0][(config - 4) as usize % 4],
        8..=11 => [10.0, 20.0, 40.0, 60.0][(config - 8) as usize % 4],
        12 | 13 => [10.0, 20.0][(config - 12) as usize],
        14 | 15 => [10.0, 20.0][(config - 14) as usize],
        16..=31 => {
            let idx = ((config - 16) % 4) as usize;
            [2.5, 5.0, 10.0, 20.0][idx]
        }
        _ => 20.0,
    };
    let frames = match toc & 0x03 {
        0 => 1,
        1 | 2 => 2,
        _ => packet.get(1).map(|b| (b & 0x3F) as u32).unwrap_or(1),
    };
    ((per_frame_ms * 48.0) as u32) * frames
}

pub fn channels(packet: &[u8]) -> u8 {
    if packet.first().map(|t| t & 0x04 != 0).unwrap_or(false) {
        2
    } else {
        1
    }
}

/// Build a playable Ogg/Opus stream from decrypted Opus packets.
pub fn wrap(frames: &[Vec<u8>], serial: u32) -> Vec<u8> {
    let frames: Vec<&Vec<u8>> = frames.iter().filter(|f| !f.is_empty()).collect();
    let ch = frames.first().map(|p| channels(p)).unwrap_or(2);

    let mut head = Vec::with_capacity(19);
    head.extend_from_slice(b"OpusHead");
    head.push(1);
    head.push(ch);
    head.extend_from_slice(&PRE_SKIP.to_le_bytes());
    head.extend_from_slice(&OPUS_SAMPLE_RATE.to_le_bytes());
    head.extend_from_slice(&0i16.to_le_bytes());
    head.push(0);

    let mut tags = Vec::new();
    tags.extend_from_slice(b"OpusTags");
    let vendor = b"mike-local";
    tags.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    tags.extend_from_slice(vendor);
    tags.extend_from_slice(&0u32.to_le_bytes());

    let mut out = Vec::new();
    out.extend(page(serial, 0, 0, OGG_BOS, &[&head]));
    out.extend(page(serial, 1, 0, 0, &[&tags]));

    let batches: Vec<&[&Vec<u8>]> = frames.chunks(PAGES_PER_FRAME_BATCH).collect();
    let mut granule: u64 = 0;
    let mut page_no: u32 = 2;
    for (i, batch) in batches.iter().enumerate() {
        for pkt in batch.iter() {
            granule += packet_samples(pkt) as u64;
        }
        let last = i + 1 == batches.len();
        let segs: Vec<&[u8]> = batch.iter().map(|p| p.as_slice()).collect();
        out.extend(page(
            serial,
            page_no,
            granule,
            if last { OGG_EOS } else { 0 },
            &segs,
        ));
        page_no += 1;
    }
    out
}

fn page(serial: u32, page_no: u32, granule: u64, flags: u8, segments: &[&[u8]]) -> Vec<u8> {
    let mut table = Vec::new();
    for seg in segments {
        let mut left = seg.len();
        while left >= 255 {
            table.push(255u8);
            left -= 255;
        }
        table.push(left as u8);
    }

    let body_len: usize = segments.iter().map(|s| s.len()).sum();
    let mut out = Vec::with_capacity(27 + table.len() + body_len);
    out.extend_from_slice(b"OggS");
    out.push(0);
    out.push(flags);
    out.extend_from_slice(&granule.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&page_no.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(table.len() as u8);
    out.extend_from_slice(&table);
    for seg in segments {
        out.extend_from_slice(seg);
    }
    let crc = crc32(&out);
    out[22..26].copy_from_slice(&crc.to_le_bytes());
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    for &b in data {
        crc ^= (b as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toc_20ms_stereo() {
        // 0xBC = config 23 (CELT WB 20 ms), stereo, one frame
        assert_eq!(packet_samples(&[0xBC, 0, 0]), 960);
        assert_eq!(channels(&[0xBC]), 2);
    }

    #[test]
    fn toc_silk_20ms() {
        // 0x4F = config 9 (SILK WB 20 ms), stereo, code 3
        assert_eq!(packet_samples(&[0x4F, 0x02]), 1920);
    }

    #[test]
    fn wraps_to_ogg() {
        let frames = vec![vec![0u8; 40]; 25];
        let data = wrap(&frames, 42);
        assert_eq!(&data[..4], b"OggS");
        assert!(data.windows(8).any(|w| w == b"OpusHead"));
        assert!(data.windows(8).any(|w| w == b"OpusTags"));
        let pages = data.windows(4).filter(|w| *w == b"OggS").count();
        assert_eq!(pages, 2 + 3); // 2 header pages + ceil(25/10)
    }
}
