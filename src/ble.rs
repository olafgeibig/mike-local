//! BLE transport: discovery, GATT connect, framed send/receive.

use std::time::{Duration, Instant};

use btleplug::api::{Central, CharPropFlags, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::{Manager, Peripheral};
use futures::stream::StreamExt;
use tokio::sync::mpsc;
use uuid::Uuid;

pub const SERVICE_UUID: Uuid = Uuid::from_u128(0x020cf5da_0000_1000_8000_00805f9b34fb);

#[derive(Debug)]
pub struct Found {
    pub peripheral: Peripheral,
    pub name: String,
    pub mac: Option<String>,
    pub bound: bool,
    pub rssi: Option<i16>,
}

impl Found {
    pub fn id(&self) -> String {
        self.peripheral.id().to_string()
    }

    pub fn label(&self) -> String {
        let addr = self
            .mac
            .clone()
            .unwrap_or_else(|| format!("uuid:{}", self.id()));
        format!(
            "{} ({}){}{}",
            self.name,
            addr,
            if self.bound { " [gebunden]" } else { "" },
            match self.rssi {
                Some(r) => format!(" {r} dBm"),
                None => String::new(),
            }
        )
    }
}

/// Scan for D3200-family devices.
pub async fn scan(timeout: Duration) -> anyhow::Result<Vec<Found>> {
    let manager = Manager::new().await?;
    let adapter = manager
        .adapters()
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("kein Bluetooth-Adapter gefunden"))?;

    adapter
        .start_scan(ScanFilter {
            services: vec![SERVICE_UUID],
        })
        .await?;
    tokio::time::sleep(timeout).await;
    let _ = adapter.stop_scan().await;

    let mut out = Vec::new();
    for p in adapter.peripherals().await? {
        let props = match p.properties().await? {
            Some(v) => v,
            None => continue,
        };
        let name = props.local_name.clone().unwrap_or_else(|| "soundcore".into());
        if name.to_lowercase().contains("soundcore") || props.services.contains(&SERVICE_UUID) {
            let (mac, bound) = manufacturer_identity(&props.manufacturer_data);
            out.push(Found {
                peripheral: p,
                name,
                mac,
                bound,
                rssi: props.rssi,
            });
        }
    }
    Ok(out)
}

/// Advertisement layout: `companyId(u16 LE) || payload`; first 6 bytes are the MAC,
/// bit 0x80 of byte 6 is the "bound" flag.
fn manufacturer_identity(data: &std::collections::HashMap<u16, Vec<u8>>) -> (Option<String>, bool) {
    for (company, payload) in data {
        if *company == 0x004C {
            continue; // Apple proximity data, not the device
        }
        let mut combined = company.to_le_bytes().to_vec();
        combined.extend_from_slice(payload);
        if combined.len() < 6 {
            continue;
        }
        let mac = combined[..6]
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(":");
        let bound = combined.get(6).map(|f| f & 0x80 != 0).unwrap_or(false);
        return (Some(mac), bound);
    }
    (None, false)
}

/// Pick one device by name / MAC / UUID substring.
pub fn select(devices: Vec<Found>, selector: Option<&str>) -> anyhow::Result<Found> {
    if devices.is_empty() {
        anyhow::bail!("kein Gerät gefunden — ist der Recorder an und in Reichweite?");
    }
    let matches: Vec<Found> = match selector {
        Some(sel) => {
            let needle = sel.to_lowercase();
            devices
                .into_iter()
                .filter(|d| {
                    d.name.to_lowercase().contains(&needle)
                        || d.mac
                            .as_deref()
                            .map(|m| m.to_lowercase().contains(&needle))
                            .unwrap_or(false)
                        || d.id().to_lowercase().contains(&needle)
                })
                .collect()
        }
        None => devices,
    };
    match matches.len() {
        0 => anyhow::bail!("kein Gerät passt zu '{selector:?}'"),
        1 => Ok(matches.into_iter().next().unwrap()),
        _ => {
            let list = matches
                .iter()
                .map(|d| format!("  • {}", d.label()))
                .collect::<Vec<_>>()
                .join("\n");
            anyhow::bail!("mehrere Geräte gefunden, bitte --device angeben:\n{list}")
        }
    }
}

pub struct Link {
    peripheral: Peripheral,
    write_char: btleplug::api::Characteristic,
    rx: mpsc::Receiver<Vec<u8>>,
}

impl Link {
    pub async fn open(peripheral: Peripheral) -> anyhow::Result<Self> {
        peripheral.connect().await?;
        peripheral.discover_services().await?;

        let chars = peripheral.characteristics();
        let write_char = chars
            .iter()
            .find(|c| {
                c.service_uuid == SERVICE_UUID
                    && (c.properties.contains(CharPropFlags::WRITE)
                        || c.properties.contains(CharPropFlags::WRITE_WITHOUT_RESPONSE))
            })
            .ok_or_else(|| anyhow::anyhow!("Schreib-Charakteristik nicht gefunden"))?
            .clone();
        let notify_char = chars
            .iter()
            .find(|c| {
                c.service_uuid == SERVICE_UUID && c.properties.contains(CharPropFlags::NOTIFY)
            })
            .ok_or_else(|| anyhow::anyhow!("Notify-Charakteristik nicht gefunden"))?
            .clone();

        peripheral.subscribe(&notify_char).await?;
        let mut stream = peripheral.notifications().await?;
        let (tx, rx) = mpsc::channel::<Vec<u8>>(1024);
        tokio::spawn(async move {
            while let Some(n) = stream.next().await {
                if tx.send(n.value).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            peripheral,
            write_char,
            rx,
        })
    }

    pub async fn send(&self, data: &[u8]) -> anyhow::Result<()> {
        let wt = if self.write_char.properties.contains(CharPropFlags::WRITE) {
            WriteType::WithResponse
        } else {
            WriteType::WithoutResponse
        };
        log::debug!("TX {} bytes: {}", data.len(), hex::encode(data));
        self.peripheral.write(&self.write_char, data, wt).await?;
        Ok(())
    }

    pub async fn recv(&mut self, timeout: Duration) -> anyhow::Result<Option<Vec<u8>>> {
        match tokio::time::timeout(timeout, self.rx.recv()).await {
            Ok(Some(v)) => {
                log::debug!("RX {} bytes: {}", v.len(), hex::encode(&v));
                Ok(Some(v))
            }
            Ok(None) => anyhow::bail!("Verbindung getrennt"),
            Err(_) => Ok(None),
        }
    }

    /// Wait for the next response with the given command type/id, discarding others.
    pub async fn wait_for(
        &mut self,
        cmd_type: u8,
        cmd_id: u8,
        timeout: Duration,
    ) -> anyhow::Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                anyhow::bail!(
                    "Timeout beim Warten auf {:02X}/{:02X}",
                    cmd_type,
                    cmd_id
                );
            }
            let pkt = match self.recv(remaining).await? {
                Some(p) => p,
                None => anyhow::bail!("Timeout beim Warten auf {:02X}/{:02X}", cmd_type, cmd_id),
            };
            match crate::proto::parse_header(&pkt) {
                Some(h) if h.cmd_type == cmd_type && h.cmd_id == cmd_id => return Ok(pkt),
                Some(h) => log::debug!(
                    "überspringe {:02X}/{:02X} (warte auf {:02X}/{:02X})",
                    h.cmd_type,
                    h.cmd_id,
                    cmd_type,
                    cmd_id
                ),
                None => log::debug!("unparsebares Paket ({} bytes)", pkt.len()),
            }
        }
    }

    pub async fn request(
        &mut self,
        data: &[u8],
        cmd_type: u8,
        cmd_id: u8,
        timeout: Duration,
    ) -> anyhow::Result<Vec<u8>> {
        self.send(data).await?;
        self.wait_for(cmd_type, cmd_id, timeout).await
    }

    pub async fn close(self) -> anyhow::Result<()> {
        self.peripheral.disconnect().await?;
        Ok(())
    }
}
