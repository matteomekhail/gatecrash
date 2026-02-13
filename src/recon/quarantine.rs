use std::path::Path;
use walkdir::WalkDir;

/// Scan common directories for files with com.apple.quarantine xattr
pub fn scan_quarantined_files() -> Vec<String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let dirs_to_scan = [
        format!("{home}/Downloads"),
        format!("{home}/Desktop"),
        "/Applications".to_string(),
    ];

    let mut quarantined = Vec::new();

    for dir in &dirs_to_scan {
        if !Path::new(dir).exists() {
            continue;
        }
        for entry in WalkDir::new(dir).max_depth(3).into_iter().filter_map(|e| e.ok()) {
            let path = entry.path();
            if let Ok(attrs) = xattr::list(path) {
                for attr in attrs {
                    if attr.to_string_lossy() == "com.apple.quarantine" {
                        quarantined.push(path.display().to_string());
                        break;
                    }
                }
            }
        }
    }

    quarantined
}
