use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub static DRY_RUN: AtomicBool = AtomicBool::new(false);

pub fn is_dry_run() -> bool {
    DRY_RUN.load(Ordering::Relaxed)
}

#[derive(Debug, thiserror::Error)]
#[allow(dead_code)]
pub enum GatecrashError {
    #[error("Command failed: {0}")]
    CommandFailed(String),
    #[error("Prerequisite not met: {0}")]
    PrerequisiteNotMet(String),
    #[error("User cancelled operation")]
    UserCancelled,
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

#[allow(dead_code)]
pub type Result<T> = std::result::Result<T, GatecrashError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechniqueResult {
    pub name: String,
    pub success: bool,
    pub details: String,
    pub detection_guidance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabReport {
    pub timestamp: String,
    pub system_info: SystemInfo,
    pub recon_results: ReconSummary,
    pub technique_results: Vec<TechniqueResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os_version: String,
    pub kernel: String,
    pub hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconSummary {
    pub gatekeeper_enabled: bool,
    pub sip_enabled: bool,
    pub quarantined_files_count: usize,
    pub available_interpreters: Vec<String>,
}

/// Helper to run a shell command and return stdout
pub fn run_command(cmd: &str, args: &[&str]) -> std::result::Result<String, GatecrashError> {
    let output = std::process::Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| GatecrashError::CommandFailed(format!("{cmd}: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !stdout.is_empty() {
        Ok(stdout)
    } else {
        Ok(format!("{stdout}{stderr}"))
    }
}

/// Setup Ctrl+C handler for cleanup
pub fn setup_ctrlc_handler() -> Arc<AtomicBool> {
    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        eprintln!("\n[!] Caught Ctrl+C — cleaning up...");
        r.store(false, Ordering::SeqCst);
        std::process::exit(1);
    })
    .expect("Error setting Ctrl+C handler");
    running
}
