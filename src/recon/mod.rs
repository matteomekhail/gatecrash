pub mod codesign;
pub mod environment;
pub mod gatekeeper;
pub mod quarantine;
pub mod sip;
pub mod tcc;

/// Aggregated security posture of the system
#[allow(dead_code)]
pub struct SecurityPosture {
    pub gatekeeper_status: String,
    pub gatekeeper_rules: Vec<String>,
    pub sip_status: String,
    pub quarantined_files: Vec<String>,
    pub tcc_entries: Vec<String>,
    pub os_version: String,
    pub kernel_version: String,
    pub interpreters: Vec<String>,
}

/// Run full system reconnaissance and return aggregated results
pub fn run_full_recon() -> SecurityPosture {
    use indicatif::{ProgressBar, ProgressStyle};

    let pb = ProgressBar::new(6);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.cyan} [{bar:40.cyan/blue}] {pos}/{len} {msg}")
            .unwrap()
            .progress_chars("█▓░"),
    );

    pb.set_message("Checking Gatekeeper...");
    let gk_status = gatekeeper::get_gatekeeper_status();
    let gk_rules = gatekeeper::get_gatekeeper_rules();
    pb.inc(1);

    pb.set_message("Checking SIP...");
    let sip_status = sip::get_sip_status();
    pb.inc(1);

    pb.set_message("Scanning quarantine attributes...");
    let quarantined = quarantine::scan_quarantined_files();
    pb.inc(1);

    pb.set_message("Querying TCC database...");
    let tcc = tcc::get_tcc_entries();
    pb.inc(1);

    pb.set_message("Gathering environment info...");
    let (os_ver, kernel) = environment::get_environment_info();
    pb.inc(1);

    pb.set_message("Enumerating interpreters...");
    let interps = environment::enumerate_interpreters();
    pb.inc(1);

    pb.finish_with_message("Reconnaissance complete!");

    SecurityPosture {
        gatekeeper_status: gk_status,
        gatekeeper_rules: gk_rules,
        sip_status: sip_status,
        quarantined_files: quarantined,
        tcc_entries: tcc,
        os_version: os_ver,
        kernel_version: kernel,
        interpreters: interps,
    }
}
