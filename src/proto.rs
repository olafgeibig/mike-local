//! Wire format and command/response definitions for the soundcore D3200.
//!
//! TX frame: `08 EE 00 00 00 | type | id | len(u16 LE) | payload | checksum`
//! RX frame: `09 FF 00 00 | flags | type | id | len(u16 LE) | payload | checksum`
//! checksum = sum of all preceding bytes, mod 256.

pub const CMD_TYPE_DEVICE: u8 = 0x01;
pub const CMD_TYPE_BINDING: u8 = 0x0B;
pub const CMD_TYPE_ENCRYPT: u8 = 0x2E;
pub const CMD_TYPE_FILE: u8 = 0x1A;
pub const CMD_TYPE_FILE_ENDTIME: u8 = 0x1B;

pub const CMD_GET_DEVICE_INFO: u8 = 0x01;
pub const CMD_SYNC_TIME: u8 = 0xA6;

pub const CMD_BIND: u8 = 0x87;
pub const CMD_BIND_CONFIRM: u8 = 0x88;
pub const CMD_AUTH: u8 = 0x8B;

pub const CMD_ECDH: u8 = 0x01;

pub const CMD_FILE_HEADER: u8 = 0x07;
pub const CMD_FILE_SLICE: u8 = 0x08;
pub const CMD_FILE_COMPLETE: u8 = 0x0A;
pub const CMD_FILE_LIST: u8 = 0x0E;
pub const CMD_DELETE_FILE: u8 = 0x10;
pub const CMD_FILE_SLICE_SUPPL: u8 = 0x12;

/// Bytes per encrypted slice payload.
pub const CHUNK_SIZE: usize = 160;
/// Bytes per slice record (seq + flags + chunk + pad).
pub const SLICE_SIZE: usize = 166;
/// AES blocks per slice (counter stride).
pub const BLOCKS_PER_SLICE: u32 = 10;

const HEADER_TX: [u8; 7] = [0x08, 0xEE, 0x00, 0x00, 0x00, 0x00, 0x00];
const HEADER_SIZE: usize = 7;

pub fn checksum(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |acc, b| acc.wrapping_add(*b))
}

pub fn frame(cmd_type: u8, cmd_id: u8, payload: &[u8]) -> Vec<u8> {
    let total = HEADER_SIZE + 2 + payload.len() + 1;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&HEADER_TX);
    out[5] = cmd_type;
    out[6] = cmd_id;
    out.push((total & 0xFF) as u8);
    out.push((total >> 8) as u8);
    out.extend_from_slice(payload);
    let cs = checksum(&out);
    out.push(cs);
    out
}

#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub cmd_type: u8,
    pub cmd_id: u8,
    /// Low nibble of the flags byte (1 = success on most responses).
    pub success: u8,
    /// High nibble of the flags byte.
    pub variant: u8,
    /// Declared total frame length.
    pub len: usize,
}

pub fn parse_header(data: &[u8]) -> Option<Header> {
    if data.len() < 9 || data[0] != 0x09 || data[1] != 0xFF {
        return None;
    }
    Some(Header {
        cmd_type: data[5],
        cmd_id: data[6],
        success: data[4] & 0x0F,
        variant: (data[4] >> 4) & 0x0F,
        len: u16::from_le_bytes([data[7], data[8]]) as usize,
    })
}

/// Payload bytes of a response frame (everything between the length field and the checksum).
pub fn payload(data: &[u8]) -> &[u8] {
    if data.len() < 10 {
        return &[];
    }
    let end = (data.len() - 1).max(9);
    &data[9..end]
}

// ---------- Command builders ----------

pub fn get_device_info() -> Vec<u8> {
    frame(CMD_TYPE_DEVICE, CMD_GET_DEVICE_INFO, &[])
}

pub fn sync_time(unix_ts: u32, tz_code: u8) -> Vec<u8> {
    let mut p = unix_ts.to_le_bytes().to_vec();
    p.push(tz_code);
    frame(CMD_TYPE_DEVICE, CMD_SYNC_TIME, &p)
}

pub fn ecdh_request(public_key: &[u8]) -> Vec<u8> {
    frame(CMD_TYPE_ENCRYPT, CMD_ECDH, public_key)
}

pub fn bind_request(account_id: &[u8; 40], unix_ts: u32, public_key: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(112);
    p.push(0x01);
    p.push(40);
    p.extend_from_slice(account_id);
    p.extend_from_slice(&unix_ts.to_le_bytes());
    p.push(65);
    p.extend_from_slice(public_key);
    frame(CMD_TYPE_BINDING, CMD_BIND, &p)
}

pub fn unbind_request() -> Vec<u8> {
    frame(CMD_TYPE_BINDING, CMD_BIND, &[0x00])
}

pub fn auth_request(account_id: &[u8; 40], ciphertext: &[u8], nonce: &[u8; 16]) -> Vec<u8> {
    let mut p = Vec::with_capacity(62);
    p.push(0x2C);
    p.extend_from_slice(ciphertext);
    p.push(0x10);
    p.extend_from_slice(nonce);
    debug_assert_eq!(p.len(), 62);
    frame(CMD_TYPE_BINDING, CMD_AUTH, &p)
}

pub fn file_list_request(page: u16) -> Vec<u8> {
    frame(CMD_TYPE_FILE, CMD_FILE_LIST, &page.to_le_bytes())
}

pub fn file_header_request(file_id: u32, offset: u32, realtime: u8) -> Vec<u8> {
    let mut p = Vec::with_capacity(9);
    p.extend_from_slice(&offset.to_le_bytes());
    p.extend_from_slice(&file_id.to_le_bytes());
    p.push(realtime);
    frame(CMD_TYPE_FILE, CMD_FILE_HEADER, &p)
}

pub fn delete_request(file_id: u32) -> Vec<u8> {
    frame(CMD_TYPE_FILE, CMD_DELETE_FILE, &file_id.to_le_bytes())
}

// ---------- Parsers ----------

#[derive(Debug, Clone)]
pub struct DeviceInfo {
    pub battery_bucket: u8,
    pub charging: bool,
    pub firmware: String,
    pub serial: String,
    pub total_kb: u32,
    pub free_kb: u32,
    pub recording: bool,
}

pub fn parse_device_info(data: &[u8]) -> Option<DeviceInfo> {
    let d = payload(data);
    if d.len() < 57 {
        return None;
    }
    let ascii = |b: &[u8]| -> String {
        b.iter()
            .filter(|c| c.is_ascii_graphic())
            .map(|c| *c as char)
            .collect::<String>()
            .trim_end()
            .to_string()
    };
    Some(DeviceInfo {
        battery_bucket: d[1],
        charging: d[2] == 1,
        firmware: ascii(&d[3..8]),
        serial: ascii(&d[8..24]),
        total_kb: u32::from_le_bytes([d[24], d[25], d[26], d[27]]),
        free_kb: u32::from_le_bytes([d[28], d[29], d[30], d[31]]),
        recording: d.get(50).copied().unwrap_or(0) == 1,
    })
}

#[derive(Debug, Clone)]
pub struct EcdhResponse {
    pub device_pubkey: Vec<u8>,
    pub device_secret: Vec<u8>,
}

pub fn parse_ecdh(data: &[u8]) -> Option<EcdhResponse> {
    let p = payload(data);
    if p.len() < 97 {
        return None;
    }
    Some(EcdhResponse {
        device_pubkey: p[0..65].to_vec(),
        device_secret: p[65..97].to_vec(),
    })
}

#[derive(Debug, Clone)]
pub struct BindConfirm {
    pub device_pubkey: Vec<u8>,
    pub device_secret: Vec<u8>,
}

pub fn parse_bind_confirm(data: &[u8]) -> Option<BindConfirm> {
    let p = payload(data);
    if p.len() < 100 || p[0] != 0x01 || p[1] != 0x41 {
        return None;
    }
    Some(BindConfirm {
        device_pubkey: p[2..67].to_vec(),
        device_secret: p[68..100].to_vec(),
    })
}

#[derive(Debug, Clone)]
pub struct FileHeader {
    pub file_id: u32,
    pub size: u32,
    pub nonce: [u8; 16],
    pub wrapped_key: [u8; 46],
    pub session_nonce: [u8; 16],
    pub code: u8,
}

pub fn parse_file_header(data: &[u8]) -> Option<FileHeader> {
    let p = payload(data);
    if p.len() < 87 {
        return None;
    }
    Some(FileHeader {
        file_id: u32::from_le_bytes([p[0], p[1], p[2], p[3]]),
        size: u32::from_le_bytes([p[4], p[5], p[6], p[7]]),
        nonce: p[8..24].try_into().ok()?,
        wrapped_key: p[24..70].try_into().ok()?,
        session_nonce: p[70..86].try_into().ok()?,
        code: p[86],
    })
}

#[derive(Debug, Clone)]
pub struct AudioSlice {
    pub seq: u32,
    pub data: Vec<u8>,
}

/// Parse one notification into slice records. Trailing partial records are ignored.
pub fn parse_slices(data: &[u8]) -> Vec<AudioSlice> {
    let mut out = Vec::new();
    let mut off = 9usize;
    while off + SLICE_SIZE <= data.len() {
        let seq = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        let chunk_start = off + 5;
        out.push(AudioSlice {
            seq,
            data: data[chunk_start..chunk_start + CHUNK_SIZE].to_vec(),
        });
        off += SLICE_SIZE;
    }
    out
}

#[derive(Debug, Clone, Copy)]
pub struct FileEntry {
    pub id: u32,
    /// Size in the file list (frames × 20 bytes), not the transfer size.
    pub size: u32,
}

pub fn parse_file_list(data: &[u8]) -> Vec<FileEntry> {
    let p = payload(data);
    if p.len() < 2 {
        return Vec::new();
    }
    let count = u16::from_le_bytes([p[0], p[1]]) as usize;
    let mut out = Vec::with_capacity(count);
    let mut off = 2;
    for _ in 0..count {
        if off + 8 > p.len() {
            break;
        }
        out.push(FileEntry {
            id: u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]),
            size: u32::from_le_bytes([p[off + 4], p[off + 5], p[off + 6], p[off + 7]]),
        });
        off += 8;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_request_matches_capture() {
        // Captured on hardware: 08 EE 00 00 00 1A 0E 0C 00 00 00 2A
        assert_eq!(
            hex::encode(file_list_request(0)).to_uppercase(),
            "08EE0000001A0E0C0000002A"
        );
    }

    #[test]
    fn parses_real_file_list_response() {
        // Captured: 09 FF 00 00 01 1A 0E 1C 00 01 00 C1 B6 1A 6B 2C FB 00 00 ...
        let raw = hex::decode("09FF0000011A0E1C000100C1B61A6B2CFB0000000000000000000071").unwrap();
        let files = parse_file_list(&raw);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].id, 0x6B1AB6C1);
        assert_eq!(files[0].size, 0x0000FB2C);
    }

    #[test]
    fn parses_real_device_info() {
        let raw = hex::decode(
            "09FF00000101014B0001090030332E363833323030376365393133316632376635A03873004038730000312E312E380721212121212132000100000030332E30320100010102000000007F",
        )
        .unwrap();
        let info = parse_device_info(&raw).unwrap();
        assert_eq!(info.firmware, "03.68");
        assert_eq!(info.serial, "32007ce9131f27f5");
        assert_eq!(info.total_kb, 7_551_136);
        assert_eq!(info.free_kb, 7_551_040);
    }

    #[test]
    fn payload_skips_header_and_checksum() {
        let raw = hex::decode("09FF0000010B8B0B0000AA").unwrap();
        assert_eq!(payload(&raw), &[0x00]);
    }
}
