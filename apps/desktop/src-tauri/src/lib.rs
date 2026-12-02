use ed25519_dalek::{Signer, SigningKey};
use mdns_sd::{ServiceDaemon, ServiceEvent};
use rand::rngs::OsRng;
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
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

fn load_or_create_signing_key() -> Result<(SigningKey, PathBuf), String> {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let dir = base.join("Bastion");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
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
        generated
    };
    Ok((signing_key, key_file))
}

#[tauri::command]
fn sign_approval(proposal_id: String) -> Result<SignedApproval, String> {
    let (signing_key, _) = load_or_create_signing_key()?;
    let msg = format!("approve:{}", proposal_id);
    let sig = signing_key.sign(msg.as_bytes());
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    Ok(SignedApproval {
        device_public_key: format!("ed25519:{}", pub_hex),
        signature: hex::encode(sig.to_bytes()),
    })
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
                        if let Some(ip) = info.get_addresses_v4().iter().next() {
                            let port = info.get_port();
                            let api_url = format!("http://{}:{}", ip, port);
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
                    Err(_) => break,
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
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let dir = base.join("Bastion");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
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
        generated
    };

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
        let _ = fs::write(
            &readme,
            "Pasta local da tua Cloud Pessoal BastionOS.\r\n",
        );
    }

    #[cfg(target_os = "windows")]
    Command::new("explorer.exe")
        .arg(&sandbox_dir)
        .spawn()
        .map_err(|e| e.to_string())?;

    Ok(sandbox_dir.to_string_lossy().into_owned())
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

    let base = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let downloads = base.join("Downloads");
    let target_dir = if downloads.is_dir() { downloads } else { base };
    let dest = target_dir.join(final_name);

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
            open_explorer_folder,
            save_and_open_pdf
        ])
        .run(tauri::generate_context!())
        .expect("error while running Bastion desktop application");
}
