use crate::common::run_command;

/// Returns (os_version, kernel_version)
pub fn get_environment_info() -> (String, String) {
    let os_version = run_command("sw_vers", &[])
        .unwrap_or_else(|_| "Unknown".to_string())
        .trim()
        .to_string();

    let kernel = run_command("uname", &["-a"])
        .unwrap_or_else(|_| "Unknown".to_string())
        .trim()
        .to_string();

    (os_version, kernel)
}

/// Enumerate available interpreters on the system
pub fn enumerate_interpreters() -> Vec<String> {
    let candidates = [
        "python3", "python", "perl", "ruby", "osascript", "swift", "bash", "zsh", "sh",
        "node", "php",
    ];

    let mut found = Vec::new();
    for name in &candidates {
        if which::which(name).is_ok() {
            let path = which::which(name)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| name.to_string());
            found.push(format!("{name} → {path}"));
        }
    }
    found
}
