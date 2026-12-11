//! High-level device operations: bind, auth, list, fetch, delete.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{Local, TimeZone};

use crate::ble::{self, Link};
use crate::binding::{Binding, Store};
use crate::proto::{self, FileEntry};
use crate::{crypto, ogg};

pub const DEFAULT_ACCOUNT: &str = "mike-local";
const SLICE_FRAME_BYTES: u32 = 166;

pub struct Device {
    pub link: Link,
    pub info: proto::DeviceInfo,
    pub mac: Option<String>,
    /// Advertisement "bound" bit (device has a binding key).
    pub bound: bool,
}

impl Device {
    pub async fn open(selector: Option<&str>, scan_time: Duration) -> anyhow::Result<Self> {
        let found = ble::select(ble::scan(scan_time).await?, selector)?;
        let mac = found.mac.clone();
        let bound = found.bound;
        let mut link = Link::open(found.peripheral).await?;
        let pkt = link
            .request(&proto::get_device_info(), 0x01, 0x01, Duration::from_secs(10))
            .await?;
        let info = proto::parse_device_info(&pkt)
            .ok_or_else(|| anyhow::anyhow!("Device-Info nicht lesbar: {}", hex::encode(&pkt)))?;
        Ok(Self { link, info, mac, bound })
    }

    pub fn binding(&self) -> anyhow::Result<Binding> {
        let store = Store::load()?;
        store
            .get(&self.info.serial)
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "kein lokales Binding für Seriennummer {} — zuerst 'mike-local bind'",
                    self.info.serial
                )
            })
    }

    /// 0B/8B: prove possession of the persistent binding key.
    pub async fn authenticate(&mut self) -> anyhow::Result<()> {
        let binding = self.binding()?;
        let account = binding.account();
        let key = binding.key();
        let nonce = crypto::random_nonce();
        let ciphertext = crypto::auth_ciphertext(&key, &account, now_ts(), &nonce);
        let pkt = self
            .link
            .request(
                &proto::auth_request(&account, &ciphertext, &nonce),
                0x0B,
                0x8B,
                Duration::from_secs(10),
            )
            .await?;
        match proto::payload(&pkt).first().copied() {
            Some(0x00) => Ok(()),
            Some(0xFD) => anyhow::bail!(
                "Gerät hat keinen Binding-Key mehr (unbound) — neu binden: mike-local bind --force"
            ),
            Some(0xFF) => anyhow::bail!(
                "Auth abgelehnt (0xFF): der lokale Key passt nicht mehr. Neu binden: mike-local bind --force"
            ),
            Some(other) => anyhow::bail!("Auth abgelehnt: Status 0x{other:02X}"),
            None => anyhow::bail!("Auth-Antwort ohne Statusbyte"),
        }
    }

    /// 2E/01: ephemeral ECDH session used for per-file key unwrapping.
    pub async fn session_key(&mut self) -> anyhow::Result<[u8; 32]> {
        let pair = crypto::KeyPair::generate();
        let pkt = self
            .link
            .request(
                &proto::ecdh_request(&pair.public),
                0x2E,
                0x01,
                Duration::from_secs(10),
            )
            .await?;
        let resp = proto::parse_ecdh(&pkt)
            .ok_or_else(|| anyhow::anyhow!("ECDH-Antwort unlesbar: {}", hex::encode(&pkt)))?;
        let shared = pair.shared_secret(&resp.device_pubkey)?;
        if shared.as_slice() != resp.device_secret.as_slice() {
            anyhow::bail!("Shared Secret weicht ab — ECDH fehlgeschlagen");
        }
        Ok(crypto::derive_key(&shared))
    }

    pub async fn bind(&mut self, account: &str, force: bool) -> anyhow::Result<()> {
        let store = Store::load()?;
        if store.get(&self.info.serial).is_some() && !force {
            anyhow::bail!(
                "Gerät {} ist bereits lokal gebunden. Neu binden mit --force (ersetzt den Key).",
                self.info.serial
            );
        }
        let account_id = pad_account(account);
        let pair = crypto::KeyPair::generate();

        self.link
            .send(&proto::bind_request(&account_id, now_ts(), &pair.public))
            .await?;

        let pkt = self
            .link
            .wait_for(0x0B, 0x88, Duration::from_secs(60))
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "keine Bind-Bestätigung (0B/88) erhalten: {e}\n\
                     Das Gerät verlangt meist eine Bestätigung — Taste am Recorder drücken und erneut versuchen."
                )
            })?;
        let confirm = proto::parse_bind_confirm(&pkt).ok_or_else(|| {
            anyhow::anyhow!("0B/88 Format unerwartet: {}", hex::encode(&pkt))
        })?;
        let shared = pair.shared_secret(&confirm.device_pubkey)?;
        if shared.as_slice() != confirm.device_secret.as_slice() {
            anyhow::bail!("Shared Secret weicht ab — Bind abgebrochen");
        }
        let binding_key = crypto::derive_key(&shared);

        let mut store = Store::load()?;
        store.put(Binding {
            serial: self.info.serial.clone(),
            account_hex: hex::encode(account_id),
            key_hex: hex::encode(binding_key),
            mac: self.mac.clone(),
            bound_at: now_iso(),
        });
        store.save()?;
        Ok(())
    }

    pub async fn unbind(&mut self) -> anyhow::Result<()> {
        let pkt = self
            .link
            .request(&proto::unbind_request(), 0x0B, 0x87, Duration::from_secs(10))
            .await?;
        let header = proto::parse_header(&pkt)
            .ok_or_else(|| anyhow::anyhow!("Unbind-Antwort unlesbar: {}", hex::encode(&pkt)))?;
        if header.success != 1 {
            anyhow::bail!("Unbind abgelehnt (Status {})", header.success);
        }
        let mut store = Store::load()?;
        store.remove(&self.info.serial);
        store.save()?;
        Ok(())
    }

    pub async fn list(&mut self) -> anyhow::Result<Vec<FileEntry>> {
        let mut all: Vec<FileEntry> = Vec::new();
        for page in 0u16..64 {
            let pkt = self
                .link
                .request(
                    &proto::file_list_request(page),
                    0x1A,
                    0x0E,
                    Duration::from_secs(10),
                )
                .await?;
            let entries = proto::parse_file_list(&pkt);
            if entries.is_empty() {
                break;
            }
            let before = all.len();
            for e in entries {
                if !all.iter().any(|x| x.id == e.id) {
                    all.push(e);
                }
            }
            if all.len() == before {
                break; // device ignored the page index
            }
        }
        all.sort_by_key(|e| e.id);
        Ok(all)
    }

    pub async fn delete(&mut self, id: u32) -> anyhow::Result<()> {
        let pkt = self
            .link
            .request(&proto::delete_request(id), 0x1A, 0x10, Duration::from_secs(10))
            .await?;
        let header = proto::parse_header(&pkt)
            .ok_or_else(|| anyhow::anyhow!("Lösch-Antwort unlesbar: {}", hex::encode(&pkt)))?;
        if header.success != 1 {
            anyhow::bail!("Löschen von {id} abgelehnt (Status {})", header.success);
        }
        Ok(())
    }

    /// Pull one file, decrypt it and write an .opus file.
    /// Resumes at the current offset if the device stalls mid-transfer.
    pub async fn fetch(
        &mut self,
        entry: FileEntry,
        session_key: &[u8; 32],
        out_dir: &Path,
    ) -> anyhow::Result<PathBuf> {
        std::fs::create_dir_all(out_dir)?;

        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut expected_frames: Option<usize> = None;
        let mut attempts = 0u32;
        let mut completed = false;

        while !completed {
            let offset = frames.len() as u32 * SLICE_FRAME_BYTES;
            if attempts > 0 {
                eprintln!(
                    "  setze fort bei Frame {} von {}…",
                    frames.len(),
                    expected_frames.unwrap_or(0)
                );
            }

            let pkt = self
                .link
                .request(
                    &proto::file_header_request(entry.id, offset, 0),
                    0x1A,
                    0x07,
                    Duration::from_secs(20),
                )
                .await?;
            let header = proto::parse_file_header(&pkt)
                .ok_or_else(|| anyhow::anyhow!("File-Header unlesbar: {}", hex::encode(&pkt)))?;
            if header.file_id != entry.id {
                anyhow::bail!(
                    "Gerät lieferte Header für {} statt für {}",
                    header.file_id,
                    entry.id
                );
            }
            match header.code {
                0 => {}
                3 if !frames.is_empty() => break,
                3 => anyhow::bail!(
                    "Datei {} ist auf dem Gerät bereits als übertragen markiert",
                    entry.id
                ),
                1 => anyhow::bail!("Datei {} existiert auf dem Gerät nicht mehr", entry.id),
                2 => anyhow::bail!("Gerät meldet lokalen Dateifehler für {}", entry.id),
                other => anyhow::bail!("unbekannter Datei-Statuscode {other}"),
            }

            if expected_frames.is_none() {
                expected_frames = Some((header.size / SLICE_FRAME_BYTES) as usize);
            }
            let target = expected_frames.unwrap_or(0);
            let file_key =
                crypto::unwrap_file_key(session_key, &header.wrapped_key, &header.session_nonce)?;

            let mut last_seq: Option<u32> = frames.len().checked_sub(1).map(|n| n as u32);
            let mut stalled = false;
            loop {
                let pkt = match self.link.recv(Duration::from_secs(20)).await? {
                    Some(p) => p,
                    None => {
                        stalled = true;
                        break;
                    }
                };
                let h = match proto::parse_header(&pkt) {
                    Some(h) => h,
                    None => continue,
                };
                if h.cmd_type != proto::CMD_TYPE_FILE {
                    continue;
                }
                match h.cmd_id {
                    proto::CMD_FILE_SLICE | proto::CMD_FILE_SLICE_SUPPL => {
                        for slice in proto::parse_slices(&pkt) {
                            if let Some(prev) = last_seq {
                                if slice.seq <= prev {
                                    continue; // duplicate after resume
                                }
                                if slice.seq != prev + 1 {
                                    anyhow::bail!(
                                        "Slice-Lücke: {} nach {} — Transfer unvollständig",
                                        slice.seq,
                                        prev
                                    );
                                }
                            } else if slice.seq != 0 {
                                anyhow::bail!("Transfer beginnt bei Slice {} statt 0", slice.seq);
                            }
                            frames.push(crypto::decrypt_slice(
                                &file_key,
                                &header.nonce,
                                slice.seq,
                                &slice.data,
                            ));
                            last_seq = Some(slice.seq);
                        }
                        if frames.len() % 200 == 0 {
                            eprint!("\r  {}/{} Frames", frames.len(), target);
                        }
                    }
                    proto::CMD_FILE_COMPLETE => {
                        completed = true;
                        break;
                    }
                    proto::CMD_FILE_HEADER => anyhow::bail!("unerwarteter zweiter File-Header"),
                    _ => {}
                }
            }

            if completed || target == 0 || frames.len() >= target {
                break;
            }
            if !stalled {
                break;
            }
            attempts += 1;
            if attempts > 3 {
                anyhow::bail!(
                    "Transfer bricht wiederholt ab ({} von {} Frames)",
                    frames.len(),
                    target
                );
            }
        }

        if !frames.is_empty() {
            eprintln!(
                "\r  {}/{} Frames",
                frames.len(),
                expected_frames.unwrap_or(frames.len())
            );
        }

        if let Some(expected) = expected_frames {
            if expected > 0 && frames.len() != expected {
                anyhow::bail!(
                    "Frame-Anzahl {} passt nicht zur angekündigten Größe ({} erwartet)",
                    frames.len(),
                    expected
                );
            }
        }

        let data = ogg::wrap(&frames, entry.id);
        let path = out_dir.join(local_name(entry.id, "opus"));
        std::fs::write(&path, data)?;
        Ok(path)
    }
}

pub fn pad_account(s: &str) -> [u8; 40] {
    let mut out = [0u8; 40];
    let bytes = s.as_bytes();
    let n = bytes.len().min(40);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

pub fn now_ts() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

pub fn now_iso() -> String {
    Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()
}

pub fn local_name(id: u32, ext: &str) -> String {
    let dt = Local
        .timestamp_opt(id as i64, 0)
        .single()
        .unwrap_or_else(Local::now);
    format!("{}_{}.{}", dt.format("%Y-%m-%d_%H%M%S"), id, ext)
}

pub fn human_duration(ms: u32) -> String {
    let secs = ms / 1000;
    format!("{}:{:02}", secs / 60, secs % 60)
}

pub fn describe(entry: &FileEntry) -> String {
    let dt = Local
        .timestamp_opt(entry.id as i64, 0)
        .single()
        .unwrap_or_else(Local::now);
    format!(
        "{}  {}  id={}",
        dt.format("%Y-%m-%d %H:%M:%S"),
        human_duration(entry.size),
        entry.id
    )
}
