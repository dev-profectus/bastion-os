pub mod tls;

use ed25519_dalek::{Signer, SigningKey};
use mdns_sd::{ServiceDaemon, ServiceEvent};
use rand::rngs::OsRng;
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Serialize)]
struct DiscoveredBox {
    name: String,
    host: String,
    api_url: String,
    mode: String,
}

#[derive(Serialize)]
struct DeviceIdentity {
    device_name: String,
    public_key: String,
    key_path: String,
}

#[derive(Serialize)]
struct SignedApproval {
    device_public_key: String,
    signature: String,
}

fn bastion_dir() -> Result<PathBuf, String> {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let dir = base.join("Bastion");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn load_or_create_signing_key() -> Result<(SigningKey, PathBuf), String> {
    let dir = bastion_dir()?;
    let key_file = dir.join("device_ed25519.key");

    let signing_key = if key_file.is_file() {
        let raw_hex = fs::read_to_string(&key_file).map_err(|e| e.to_string())?;
        let decoded = hex::decode(raw_hex.trim()).map_err(|e| e.to_string())?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| "Invalid Ed25519 key length".to_string())?;
        SigningKey::from_bytes(&arr)
    } else {
        let mut csprng = OsRng;
        let generated = SigningKey::generate(&mut csprng);
        fs::write(&key_file, hex::encode(generated.to_bytes())).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600));
        }
        generated
    };
    Ok((signing_key, key_file))
}

#[tauri::command]
fn sign_approval(
    box_public_key: String,
    proposal_id: String,
    action: String,
    params_sha256: String,
) -> Result<SignedApproval, String> {
    sign(&approval_message(
        &box_public_key,
        &proposal_id,
        &action,
        &params_sha256,
    ))
}

fn sign(msg: &str) -> Result<SignedApproval, String> {
    let (signing_key, _) = load_or_create_signing_key()?;
    let sig = signing_key.sign(msg.as_bytes());
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    Ok(SignedApproval {
        device_public_key: format!("ed25519:{}", pub_hex),
        signature: hex::encode(sig.to_bytes()),
    })
}

// Each purpose has its own prefix and its own command: the window never asks for a signature over
// text of its choice. `protocol-vectors.json` keeps these equal to bastion-core's.
fn approval_message(
    box_public_key: &str,
    proposal_id: &str,
    action: &str,
    params_sha256: &str,
) -> String {
    format!(
        "approve:{}:{}:{}:{}",
        box_public_key, proposal_id, action, params_sha256
    )
}

fn rejection_message(box_public_key: &str, proposal_id: &str) -> String {
    format!("reject:{}:{}", box_public_key, proposal_id)
}

fn wizard_message(
    box_public_key: &str,
    device_id: &str,
    enable_apps: &[String],
    backup_target: &str,
    emergency_kit_printed: bool,
) -> String {
    format!(
        "wizard.complete:{}:{}:{}:{}:{}",
        box_public_key,
        device_id,
        enable_apps.join(","),
        backup_target,
        emergency_kit_printed
    )
}

/// `kit` names the last Emergency Kit of the box; None when it has none.
fn kit_message(box_public_key: &str, step: &str, kit: Option<&str>) -> Result<String, String> {
    let kit = kit.unwrap_or("none");
    let named = kit.len() == 16 && kit.bytes().all(|b| b.is_ascii_hexdigit());
    if !matches!(step, "renew" | "confirm") || !(named || kit == "none") {
        return Err("Invalid Emergency Kit step".to_string());
    }
    Ok(format!("recovery.{}:{}:{}", step, box_public_key, kit))
}

/// The lines of an app are free text, so the box only shows them to a computer that it knows.
/// `nonce` goes in a header of the same request, so what is signed is worth nothing in another.
fn logs_message(box_public_key: &str, service: &str, nonce: &str) -> Result<String, String> {
    let named = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    if service.is_empty() || service.len() > 32 || !service.bytes().all(named) {
        return Err("Invalid service".to_string());
    }
    check_nonce(nonce)?;
    Ok(format!("logs.read:{}:{}:{}", box_public_key, service, nonce))
}

fn check_nonce(nonce: &str) -> Result<(), String> {
    if nonce.len() != 32 || !nonce.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("Invalid nonce".to_string());
    }
    Ok(())
}

fn devices_message(box_public_key: &str, nonce: &str) -> Result<String, String> {
    check_nonce(nonce)?;
    Ok(format!("devices.read:{}:{}", box_public_key, nonce))
}

/// Which backups there are tells on which days somebody used the box.
fn snapshots_message(box_public_key: &str, nonce: &str) -> Result<String, String> {
    check_nonce(nonce)?;
    Ok(format!("snapshots.read:{}:{}", box_public_key, nonce))
}

fn invite_message(box_public_key: &str, nonce: &str) -> Result<String, String> {
    check_nonce(nonce)?;
    Ok(format!("devices.invite:{}:{}", box_public_key, nonce))
}

fn audit_export_message(box_public_key: &str, format: &str, nonce: &str) -> Result<String, String> {
    check_nonce(nonce)?;
    if !AUDIT_FORMATS.contains(&format) {
        return Err("Invalid format".to_string());
    }
    Ok(format!("audit.export:{}:{}:{}", box_public_key, format, nonce))
}

#[tauri::command]
fn sign_devices(box_public_key: String, nonce: String) -> Result<SignedApproval, String> {
    sign(&devices_message(&box_public_key, &nonce)?)
}

#[tauri::command]
fn sign_snapshots(box_public_key: String, nonce: String) -> Result<SignedApproval, String> {
    sign(&snapshots_message(&box_public_key, &nonce)?)
}

#[tauri::command]
fn sign_invite(box_public_key: String, nonce: String) -> Result<SignedApproval, String> {
    sign(&invite_message(&box_public_key, &nonce)?)
}

#[tauri::command]
fn sign_audit_export(
    box_public_key: String,
    format: String,
    nonce: String,
) -> Result<SignedApproval, String> {
    sign(&audit_export_message(&box_public_key, &format, &nonce)?)
}

#[tauri::command]
fn sign_logs(
    box_public_key: String,
    service: String,
    nonce: String,
) -> Result<SignedApproval, String> {
    sign(&logs_message(&box_public_key, &service, &nonce)?)
}

#[tauri::command]
fn sign_kit(
    box_public_key: String,
    step: String,
    kit: Option<String>,
) -> Result<SignedApproval, String> {
    sign(&kit_message(&box_public_key, &step, kit.as_deref())?)
}

#[tauri::command]
fn sign_rejection(box_public_key: String, proposal_id: String) -> Result<SignedApproval, String> {
    sign(&rejection_message(&box_public_key, &proposal_id))
}

#[tauri::command]
fn sign_wizard(
    box_public_key: String,
    device_id: String,
    enable_apps: Vec<String>,
    backup_target: String,
    emergency_kit_printed: bool,
) -> Result<SignedApproval, String> {
    sign(&wizard_message(
        &box_public_key,
        &device_id,
        &enable_apps,
        &backup_target,
        emergency_kit_printed,
    ))
}

fn is_box_key(key: &str) -> bool {
    key.strip_prefix("ed25519:").is_some_and(|raw| {
        raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn read_box_keys(file: &Path) -> Result<Vec<String>, String> {
    match fs::read_to_string(file) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{}: {}", file.display(), e)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {}", file.display(), e)),
    }
}

fn add_box_key(file: &Path, key: String) -> Result<(), String> {
    if !is_box_key(&key) {
        return Err("Invalid box key".to_string());
    }
    let mut keys = read_box_keys(file)?;
    if keys.contains(&key) {
        return Ok(());
    }
    keys.push(key);
    let text = serde_json::to_string_pretty(&keys).map_err(|e| e.to_string())?;
    // Written aside and renamed, so a crash never leaves half a file.
    let draft = file.with_extension("json.new");
    fs::write(&draft, text).map_err(|e| e.to_string())?;
    fs::rename(&draft, file).map_err(|e| e.to_string())
}

/// The keys of the boxes this computer paired with.
#[tauri::command]
fn load_box_keys() -> Result<Vec<String>, String> {
    read_box_keys(&bastion_dir()?.join("boxes.json"))
}

#[tauri::command]
fn keep_box_key(public_key: String) -> Result<(), String> {
    add_box_key(&bastion_dir()?.join("boxes.json"), public_key)
}

#[tauri::command]
fn discover_appliances() -> Vec<DiscoveredBox> {
    let mut found: Vec<DiscoveredBox> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();

    if let Ok(mdns) = ServiceDaemon::new() {
        if let Ok(receiver) = mdns.browse("_bastion._tcp.local.") {
            let deadline = Instant::now() + Duration::from_millis(1200);
            while Instant::now() < deadline {
                match receiver.recv_timeout(Duration::from_millis(200)) {
                    Ok(ServiceEvent::ServiceResolved(info)) => {
                        // This computer is trusted without a signature: nobody on the network
                        // may announce it as their address.
                        if let Some(ip) =
                            info.get_addresses_v4().iter().find(|ip| !ip.is_loopback())
                        {
                            let port = info.get_port();
                            let api_url = format!("https://{}:{}", ip, port);
                            if seen_urls.insert(api_url.clone()) {
                                let host = info.get_hostname().trim_end_matches('.').to_string();
                                let label = info
                                    .get_fullname()
                                    .split('.')
                                    .next()
                                    .unwrap_or("BastionOS")
                                    .to_string();
                                found.push(DiscoveredBox {
                                    name: label,
                                    host,
                                    api_url,
                                    mode: "live".to_string(),
                                });
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        if Instant::now() >= deadline {
                            break;
                        }
                    }
                }
            }
        }
        let _ = mdns.shutdown();
    }

    found.push(DiscoveredBox {
        name: "Bastion Sandbox Local".to_string(),
        host: "127.0.0.1".to_string(),
        api_url: "http://127.0.0.1:8420".to_string(),
        mode: "sandbox".to_string(),
    });
    found
}

#[tauri::command]
fn get_or_create_device_identity() -> Result<DeviceIdentity, String> {
    let (signing_key, key_file) = load_or_create_signing_key()?;

    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let device_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "PC-Pessoal".to_string());

    Ok(DeviceIdentity {
        device_name,
        public_key: format!("ed25519:{}", pub_hex),
        key_path: key_file.to_string_lossy().into_owned(),
    })
}

#[tauri::command]
fn open_explorer_folder(path_hint: String) -> Result<String, String> {
    let _ = path_hint;
    let base = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let sandbox_dir = base.join("Bastion_Files");
    fs::create_dir_all(&sandbox_dir).map_err(|e| e.to_string())?;

    let readme = sandbox_dir.join("LEIA-ME.txt");
    if !readme.exists() {
        let _ = fs::write(&readme, "Pasta local da tua Cloud Pessoal BastionOS.\r\n");
    }

    #[cfg(target_os = "windows")]
    Command::new("explorer.exe")
        .arg(&sandbox_dir)
        .spawn()
        .map_err(|e| e.to_string())?;

    Ok(sandbox_dir.to_string_lossy().into_owned())
}

/// The downloads of this user, or their home folder when there is no such folder in it.
fn downloads_dir() -> PathBuf {
    let base = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let downloads = base.join("Downloads");
    if downloads.is_dir() {
        downloads
    } else {
        base
    }
}

const DIAGNOSTICS_FORMATS: &[&str] = &["md", "json"];
const AUDIT_FORMATS: &[&str] = &["json", "csv"];

/// Saves the report beside the ones before it, never over one, and only as text or data: the bytes
/// come from the box, so the window chooses neither the name nor any other extension.
fn save_report(
    dir: &Path,
    name: &str,
    formats: &[&str],
    format: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    if !formats.contains(&format) {
        return Err("Invalid report format".to_string());
    }
    for n in 1..1000 {
        let copy = if n == 1 {
            String::new()
        } else {
            format!(" ({})", n)
        };
        let dest = dir.join(format!("{}{}.{}", name, copy, format));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
        {
            Ok(mut file) => {
                file.write_all(bytes).map_err(|e| e.to_string())?;
                return Ok(dest);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {}", dest.display(), e)),
        }
    }
    Err("Too many reports in the same folder".to_string())
}

#[tauri::command]
fn save_diagnostics(bytes: Vec<u8>, format: String) -> Result<String, String> {
    let (dir, name) = (downloads_dir(), "BastionOS-diagnostics");
    save_report(&dir, name, DIAGNOSTICS_FORMATS, &format, &bytes)
        .map(|dest| dest.to_string_lossy().into_owned())
}

#[tauri::command]
fn save_audit(hex: String, format: String) -> Result<String, String> {
    // Tens of megabytes as a list of numbers would be too much for the window.
    let bytes = hex::decode(hex).map_err(|e| e.to_string())?;
    let (dir, name) = (downloads_dir(), "BastionOS-audit");
    save_report(&dir, name, AUDIT_FORMATS, &format, &bytes)
        .map(|dest| dest.to_string_lossy().into_owned())
}

#[tauri::command]
fn save_and_open_pdf(bytes: Vec<u8>, filename: String) -> Result<String, String> {
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect();
    let final_name = if safe_name.ends_with(".pdf") && !safe_name.starts_with('.') {
        safe_name
    } else {
        "BastionOS-Emergency-Kit.pdf".to_string()
    };

    let dest = downloads_dir().join(final_name);

    fs::write(&dest, bytes).map_err(|e| e.to_string())?;

    #[cfg(target_os = "windows")]
    Command::new("explorer.exe")
        .arg(&dest)
        .spawn()
        .map_err(|e| e.to_string())?;

    Ok(dest.to_string_lossy().into_owned())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            discover_appliances,
            get_or_create_device_identity,
            sign_approval,
            sign_rejection,
            sign_wizard,
            sign_kit,
            sign_logs,
            sign_devices,
            sign_snapshots,
            sign_invite,
            sign_audit_export,
            load_box_keys,
            keep_box_key,
            tls::box_key,
            tls::box_request,
            open_explorer_folder,
            save_and_open_pdf,
            save_diagnostics,
            save_audit
        ])
        .run(tauri::generate_context!())
        .expect("error while running Bastion desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_the_ones_bastion_core_checks() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../src/protocol-vectors.json")).unwrap();
        let text = |v: &serde_json::Value| v.as_str().unwrap().to_string();

        let approve = &vectors["approve"];
        assert_eq!(
            approval_message(
                &text(&approve["box_public_key"]),
                &text(&approve["proposal_id"]),
                &text(&approve["action"]),
                &text(&approve["params_sha256"]),
            ),
            text(&approve["message"])
        );
        let reject = &vectors["reject"];
        assert_eq!(
            rejection_message(
                &text(&reject["box_public_key"]),
                &text(&reject["proposal_id"])
            ),
            text(&reject["message"])
        );
        let logs = &vectors["logs"];
        let logs_box = text(&logs["box_public_key"]);
        assert_eq!(
            logs_message(&logs_box, &text(&logs["service"]), &text(&logs["nonce"])).unwrap(),
            text(&logs["message"])
        );
        for service in ["", "a:b", "a/b", "A", &"a".repeat(33)] {
            assert!(logs_message(&logs_box, service, &"a".repeat(32)).is_err());
        }
        for nonce in ["", "a:b", &"A".repeat(32), &"a".repeat(31)] {
            assert!(logs_message(&logs_box, "adguard", nonce).is_err());
        }
        let devices = &vectors["devices"];
        assert_eq!(
            devices_message(&logs_box, &text(&devices["nonce"])).unwrap(),
            text(&devices["message"])
        );
        let snapshots = &vectors["snapshots"];
        assert_eq!(
            snapshots_message(&logs_box, &text(&snapshots["nonce"])).unwrap(),
            text(&snapshots["message"])
        );
        assert!(snapshots_message(&logs_box, "a:b").is_err());
        let invite = &vectors["invite"];
        assert_eq!(
            invite_message(&logs_box, &text(&invite["nonce"])).unwrap(),
            text(&invite["message"])
        );
        assert!(invite_message(&logs_box, "a:b").is_err());
        let export = &vectors["audit_export"];
        let nonce = text(&export["nonce"]);
        assert_eq!(
            audit_export_message(&logs_box, &text(&export["fmt"]), &nonce).unwrap(),
            text(&export["message"])
        );
        for format in ["", "md", "CSV", "csv:x"] {
            assert!(audit_export_message(&logs_box, format, &nonce).is_err());
        }
        assert!(audit_export_message(&logs_box, "csv", "a:b").is_err());
        assert!(devices_message(&logs_box, "a:b").is_err());
        let asked = &vectors["wizard"]["request"];
        let apps: Vec<String> = asked["enable_apps"]
            .as_array()
            .unwrap()
            .iter()
            .map(text)
            .collect();
        assert_eq!(
            wizard_message(
                &text(&asked["box_public_key"]),
                &text(&asked["device_id"]),
                &apps,
                &text(&asked["backup_target"]),
                asked["emergency_kit_printed"].as_bool().unwrap(),
            ),
            text(&vectors["wizard"]["message"])
        );
        let kit = &vectors["recovery"];
        let box_key = text(&kit["request"]["box_public_key"]);
        assert_eq!(
            kit_message(&box_key, "renew", None).unwrap(),
            text(&kit["renew"])
        );
        assert_eq!(
            kit_message(&box_key, "confirm", kit["kit"].as_str()).unwrap(),
            text(&kit["confirm"])
        );
        for (step, name) in [
            ("claim", None),
            ("", None),
            ("renew:x", None),
            ("renew", Some("")),
            ("renew", Some("0123456789abcde:")),
        ] {
            assert!(kit_message(&box_key, step, name).is_err());
        }
    }

    #[test]
    fn box_keys_are_kept_once_and_a_damaged_file_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("bastion-keys-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("boxes.json");
        let key = format!("ed25519:{}", "ab".repeat(32));

        assert_eq!(read_box_keys(&file).unwrap(), Vec::<String>::new());
        add_box_key(&file, key.clone()).unwrap();
        add_box_key(&file, key.clone()).unwrap();
        assert_eq!(read_box_keys(&file).unwrap(), vec![key.clone()]);
        assert!(add_box_key(&file, "ed25519:zz".to_string()).is_err());

        fs::write(&file, "[").unwrap();
        assert!(add_box_key(&file, key).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "[");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_report_is_never_saved_over_another_nor_as_something_that_runs() {
        let dir = std::env::temp_dir().join(format!("bastion-report-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let report = |format: &str, bytes: &[u8]| {
            save_report(&dir, "BastionOS-diagnostics", DIAGNOSTICS_FORMATS, format, bytes)
        };
        let audit = |format: &str, bytes: &[u8]| {
            save_report(&dir, "BastionOS-audit", AUDIT_FORMATS, format, bytes)
        };
        let first = report("md", b"one").unwrap();
        let second = report("md", b"two").unwrap();
        let data = report("json", b"{}").unwrap();

        assert_eq!(first, dir.join("BastionOS-diagnostics.md"));
        assert_eq!(second, dir.join("BastionOS-diagnostics (2).md"));
        assert_eq!(data, dir.join("BastionOS-diagnostics.json"));
        assert_eq!(fs::read(&first).unwrap(), b"one");
        assert_eq!(fs::read(&second).unwrap(), b"two");
        for format in ["", "exe", "MD", "md.bat", "/../../x.md", "json\0"] {
            assert!(report(format, b"no").is_err(), "{format:?}");
            assert!(audit(format, b"no").is_err(), "{format:?}");
        }
        assert!(report("csv", b"no").is_err() && audit("md", b"no").is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
        for (n, name) in ["BastionOS-audit.csv", "BastionOS-audit (2).csv"].iter().enumerate() {
            assert_eq!(audit("csv", &[n as u8]).unwrap(), dir.join(name));
        }
        assert_eq!(fs::read(dir.join("BastionOS-audit.csv")).unwrap(), [0]);
        assert!(save_report(&dir.join("missing"), "x", &["md"], "md", b"no").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
