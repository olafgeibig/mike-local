//! mike-local — local BLE client for soundcore Work (D3200) recorders.
//!
//! bind · unbind · list · fetch (with optional convert + delete) · delete

mod binding;
mod ble;
mod crypto;
mod device;
mod ogg;
mod proto;

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use chrono::{Local, TimeZone};
use clap::{Parser, Subcommand};

use crate::binding::Store;
use crate::device::{describe, local_name, Device};
use crate::proto::FileEntry;

#[derive(Parser)]
#[command(
    name = "mike-local",
    about = "Lokaler BLE-Client für soundcore Work (D3200): binden, listen, holen, löschen",
    version
)]
struct Cli {
    /// Gerät wählen (Teil von Name, MAC oder UUID)
    #[arg(short, long, global = true)]
    device: Option<String>,

    /// Scan-Dauer in Sekunden
    #[arg(long, global = true, default_value_t = 5)]
    scan_time: u64,

    /// Debug-Logging
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Geräte in Reichweite anzeigen
    Scan,
    /// Akku, Firmware, Speicher, Bindungsstatus
    Info,
    /// Gerät lokal binden und Key speichern
    Bind {
        /// Account-Kennung (40 Byte, wird auf dem Gerät hinterlegt)
        #[arg(long)]
        account: Option<String>,
        /// Bestehende lokale Bindung überschreiben
        #[arg(long)]
        force: bool,
    },
    /// Lokale Bindung am Gerät löschen
    Unbind {
        #[arg(long)]
        yes: bool,
    },
    /// Dateien auf dem Gerät auflisten
    List,
    /// Dateien herunterladen
    Fetch {
        /// Nur diese Datei-ID
        #[arg(long)]
        file: Option<u32>,
        /// Nur die neueste Datei
        #[arg(long)]
        newest: bool,
        /// Alle Dateien (auch bereits heruntergeladene)
        #[arg(long)]
        all: bool,
        /// Nach erfolgreichem Download vom Gerät löschen
        #[arg(long)]
        delete: bool,
        /// Zusätzlich konvertieren: m4a, mp3 oder wav
        #[arg(long, value_name = "FORMAT")]
        convert: Option<String>,
        /// Zielverzeichnis (Default: ~/Downloads/mike-local)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Bereits vorhandene Dateien erneut laden
        #[arg(long)]
        force: bool,
    },
    /// Dateien vom Gerät löschen
    Delete {
        /// ID, Datum (z.B. 2026-12-10 oder 2026-12-10_1527), Dateiname oder Teil davon
        targets: Vec<String>,
        /// Alle Dateien löschen
        #[arg(long)]
        all: bool,
        /// Ohne Rückfrage
        #[arg(long)]
        yes: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or(if cli.verbose { "debug" } else { "warn" }),
    )
    .init();

    let scan_time = Duration::from_secs(cli.scan_time);

    match cli.cmd {
        Cmd::Scan => {
            let devices = ble::scan(scan_time).await?;
            if devices.is_empty() {
                println!("Keine Geräte gefunden.");
            }
            for (i, d) in devices.iter().enumerate() {
                println!("  [{i}] {}", d.label());
            }
        }

        Cmd::Info => {
            let dev = Device::open(cli.device.as_deref(), scan_time).await?;
            print_info(&dev);
            let store = Store::load()?;
            match store.get(&dev.info.serial) {
                Some(b) => println!(
                    "lokales Binding : ja (Account '{}', gebunden {})",
                    String::from_utf8_lossy(&b.account())
                        .trim_end_matches('\0')
                        .to_string(),
                    b.bound_at
                ),
                None => println!("lokales Binding : nein — 'mike-local bind'"),
            }
            dev.link.close().await?;
        }

        Cmd::Bind { account, force } => {
            let mut dev = Device::open(cli.device.as_deref(), scan_time).await?;
            print_info(&dev);
            let account = account.unwrap_or_else(|| device::DEFAULT_ACCOUNT.to_string());
            println!("\nBinde an Account '{account}'…");
            println!("Falls das Gerät eine Bestätigung verlangt: Taste am Recorder drücken.");
            dev.bind(&account, force).await?;
            println!("gebunden ✓  Key gespeichert in {}", Store::path().display());
            dev.link.close().await?;
        }

        Cmd::Unbind { yes } => {
            let mut dev = Device::open(cli.device.as_deref(), scan_time).await?;
            print_info(&dev);
            if !yes && !confirm("Lokale Bindung am Gerät löschen?")? {
                println!("abgebrochen");
                return Ok(());
            }
            dev.unbind().await?;
            println!("Bindung gelöscht ✓  lokaler Key entfernt");
            dev.link.close().await?;
        }

        Cmd::List => {
            let mut dev = Device::open(cli.device.as_deref(), scan_time).await?;
            dev.authenticate().await?;
            let files = dev.list().await?;
            print_files(&files);
            dev.link.close().await?;
        }

        Cmd::Fetch {
            file,
            newest,
            all,
            delete,
            convert,
            out,
            force,
        } => {
            let out_dir = out.unwrap_or_else(default_out_dir);
            let mut dev = Device::open(cli.device.as_deref(), scan_time).await?;
            dev.authenticate().await?;
            let files = dev.list().await?;
            if files.is_empty() {
                println!("Keine Dateien auf dem Gerät.");
                dev.link.close().await?;
                return Ok(());
            }

            let selected: Vec<FileEntry> = if let Some(id) = file {
                files.iter().filter(|f| f.id == id).copied().collect()
            } else if newest {
                files.last().copied().into_iter().collect()
            } else if all {
                files.clone()
            } else {
                files
                    .iter()
                    .filter(|f| force || !already_present(&out_dir, f.id))
                    .copied()
                    .collect()
            };
            if selected.is_empty() {
                println!("Nichts zu tun (alles bereits vorhanden, --all erzwingt).");
                dev.link.close().await?;
                return Ok(());
            }

            let session = dev.session_key().await?;
            for entry in selected {
                println!("\n{}", describe(&entry));
                let path = dev.fetch(entry, &session, &out_dir).await?;
                let size = std::fs::metadata(&path)?.len();
                println!("gespeichert: {} ({size} Bytes)", path.display());
                verify_ogg(&path)?;

                if let Some(fmt) = &convert {
                    let converted = convert_file(&path, fmt).await?;
                    println!("konvertiert: {}", converted.display());
                }
                if delete {
                    dev.delete(entry.id).await?;
                    println!("vom Gerät gelöscht: {}", entry.id);
                }
            }
            dev.link.close().await?;
        }

        Cmd::Delete { targets, all, yes } => {
            let mut dev = Device::open(cli.device.as_deref(), scan_time).await?;
            dev.authenticate().await?;
            let files = dev.list().await?;
            if files.is_empty() {
                println!("Keine Dateien auf dem Gerät.");
                dev.link.close().await?;
                return Ok(());
            }
            let selected = if all {
                files.clone()
            } else if targets.is_empty() {
                bail!("keine Ziele angegeben — IDs/Daten nennen oder --all");
            } else {
                resolve_targets(&targets, &files)?
            };

            println!("Diese Dateien werden gelöscht:");
            print_files(&selected);
            if !yes && !confirm(&format!("{} Datei(en) vom Gerät löschen?", selected.len()))? {
                println!("abgebrochen");
                dev.link.close().await?;
                return Ok(());
            }
            for entry in &selected {
                dev.delete(entry.id).await?;
                println!("gelöscht: {} ({})", entry.id, describe(entry));
            }
            dev.link.close().await?;
        }
    }

    Ok(())
}

fn print_info(dev: &Device) {
    let info = &dev.info;
    let used = info.total_kb.saturating_sub(info.free_kb);
    println!("MAC     : {}", dev.mac.clone().unwrap_or_else(|| "unbekannt".into()));
    println!("Firmware: {}", info.firmware);
    println!("Serie   : {}", info.serial);
    println!(
        "Akku    : {} %{}",
        ((info.battery_bucket as u32 + 1) * 10).min(100),
        if info.charging { " (lädt)" } else { "" }
    );
    println!(
        "Speicher: {:.2} GiB belegt von {:.2} GiB ({} KB frei)",
        used as f64 / 1024.0 / 1024.0,
        info.total_kb as f64 / 1024.0 / 1024.0,
        info.free_kb
    );
    if info.recording {
        println!("Status  : nimmt gerade auf");
    }
    println!(
        "Bind-Bit: {}",
        if dev.bound { "gesetzt" } else { "nicht gesetzt" }
    );
}

fn print_files(files: &[FileEntry]) {
    if files.is_empty() {
        println!("Keine Dateien.");
        return;
    }
    println!("{:>3}  {:<19}  {:>6}  {}", "#", "aufgenommen", "Dauer", "ID");
    for (i, f) in files.iter().enumerate() {
        let dt = Local
            .timestamp_opt(f.id as i64, 0)
            .single()
            .unwrap_or_else(Local::now);
        println!(
            "{:>3}  {:<19}  {:>6}  {}",
            i + 1,
            dt.format("%Y-%m-%d %H:%M:%S"),
            device::human_duration(f.size),
            f.id
        );
    }
}

fn default_out_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join("Downloads/mike-local")
}

fn already_present(dir: &Path, id: u32) -> bool {
    let suffix = format!("_{id}.opus");
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .any(|e| e.file_name().to_string_lossy().ends_with(&suffix))
        })
        .unwrap_or(false)
}

fn verify_ogg(path: &Path) -> anyhow::Result<()> {
    let head = std::fs::read(path)?;
    if head.len() < 4 || &head[..4] != b"OggS" {
        bail!("{} ist kein gültiges Ogg — Download fehlerhaft", path.display());
    }
    Ok(())
}

fn confirm(question: &str) -> anyhow::Result<bool> {
    print!("{question} [j/N] ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_lowercase().as_str(),
        "j" | "ja" | "y" | "yes"
    ))
}

fn resolve_targets(targets: &[String], files: &[FileEntry]) -> anyhow::Result<Vec<FileEntry>> {
    let mut out: Vec<FileEntry> = Vec::new();
    for target in targets {
        let needle = target.trim().to_lowercase();
        if let Ok(id) = needle.parse::<u32>() {
            if let Some(entry) = files.iter().find(|f| f.id == id) {
                if !out.iter().any(|e| e.id == entry.id) {
                    out.push(*entry);
                }
                continue;
            }
        }
        let matches: Vec<&FileEntry> = files
            .iter()
            .filter(|f| {
                let stem = local_name(f.id, "opus");
                let stem = stem.trim_end_matches(".opus").to_lowercase();
                let dt = Local
                    .timestamp_opt(f.id as i64, 0)
                    .single()
                    .unwrap_or_else(Local::now);
                stem.contains(&needle)
                    || dt
                        .format("%Y-%m-%d %H:%M:%S")
                        .to_string()
                        .to_lowercase()
                        .contains(&needle)
            })
            .collect();
        match matches.len() {
            0 => bail!("keine Datei passt zu '{target}'"),
            1 => {
                let entry = *matches[0];
                if !out.iter().any(|e| e.id == entry.id) {
                    out.push(entry);
                }
            }
            _ => bail!(
                "'{target}' passt auf mehrere Dateien — bitte ID angeben:\n{}",
                matches
                    .iter()
                    .map(|f| format!("  {}", describe(f)))
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
        }
    }
    Ok(out)
}

async fn convert_file(path: &Path, format: &str) -> anyhow::Result<PathBuf> {
    let (ext, codec): (&str, &[&str]) = match format.to_lowercase().as_str() {
        "m4a" => ("m4a", &["-c:a", "aac", "-b:a", "96k"]),
        "mp3" => ("mp3", &["-c:a", "libmp3lame", "-b:a", "96k"]),
        "wav" => ("wav", &["-c:a", "pcm_s16le"]),
        other => bail!("unbekanntes Format '{other}' — m4a, mp3 oder wav"),
    };
    let out = path.with_extension(ext);

    let status = tokio::process::Command::new("ffmpeg")
        .arg("-hide_banner")
        .arg("-loglevel")
        .arg("error")
        .arg("-y")
        .arg("-i")
        .arg(path)
        .args(codec)
        .arg(&out)
        .status()
        .await
        .context("ffmpeg nicht gefunden — bitte installieren (brew install ffmpeg)")?;
    if !status.success() {
        bail!("ffmpeg ist mit Fehler beendet ({status})");
    }
    Ok(out)
}
