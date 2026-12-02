use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[tauri::command]
fn discover_appliance() -> serde_json::Value {
    serde_json::json!({
        "mode": "sandbox",
        "host": "bastion.local",
        "api_url": "http://127.0.0.1:8420",
        "mdns_service": "_bastion._tcp.local"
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
            "Pasta local da tua Cloud Pessoal BastionOS (Modo Sandbox v0.1).\r\n",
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
            discover_appliance,
            open_explorer_folder,
            save_and_open_pdf
        ])
        .run(tauri::generate_context!())
        .expect("error while running Bastion desktop application");
}
