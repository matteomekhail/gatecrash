use crate::common::LabReport;
use colored::Colorize;
use std::fs;
use std::path::PathBuf;

/// Print a formatted terminal summary of the lab report
pub fn print_terminal_report(report: &LabReport) {
    println!(
        "\n{}",
        "╔══════════════════════════════════════════════╗"
            .bright_cyan()
            .bold()
    );
    println!(
        "{}",
        "║           GATECRASH LAB REPORT               ║"
            .bright_cyan()
            .bold()
    );
    println!(
        "{}",
        "╚══════════════════════════════════════════════╝"
            .bright_cyan()
            .bold()
    );

    println!("\n{}", "── System Info ──".bright_yellow().bold());
    println!("  Timestamp:  {}", report.timestamp);
    println!("  OS:         {}", report.system_info.os_version);
    println!("  Kernel:     {}", report.system_info.kernel);
    println!("  Hostname:   {}", report.system_info.hostname);

    println!("\n{}", "── Recon Summary ──".bright_yellow().bold());
    println!(
        "  Gatekeeper: {}",
        if report.recon_results.gatekeeper_enabled {
            "ENABLED".bright_green()
        } else {
            "DISABLED".bright_red()
        }
    );
    println!(
        "  SIP:        {}",
        if report.recon_results.sip_enabled {
            "ENABLED".bright_green()
        } else {
            "DISABLED".bright_red()
        }
    );
    println!(
        "  Quarantined files: {}",
        report.recon_results.quarantined_files_count
    );
    println!(
        "  Interpreters: {}",
        report.recon_results.available_interpreters.join(", ")
    );

    println!("\n{}", "── Technique Results ──".bright_yellow().bold());
    if report.technique_results.is_empty() {
        println!("  No techniques were executed.");
    } else {
        for (i, t) in report.technique_results.iter().enumerate() {
            let status = if t.success {
                "PASS".bright_green().bold()
            } else {
                "FAIL".bright_red().bold()
            };
            println!("  T{}: {} [{}]", i + 1, t.name, status);
            println!("       {}", t.details.bright_black());
        }
    }

    let passed = report.technique_results.iter().filter(|t| t.success).count();
    let total = report.technique_results.len();
    println!(
        "\n  {} {}/{} techniques succeeded",
        "Summary:".bright_white().bold(),
        passed,
        total
    );
}

/// Export report as JSON file
pub fn export_json_report(report: &LabReport) {
    let filename = format!(
        "gatecrash_report_{}.json",
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    );
    let path = PathBuf::from(&filename);

    match serde_json::to_string_pretty(report) {
        Ok(json) => match fs::write(&path, &json) {
            Ok(()) => {
                println!(
                    "\n{}",
                    format!("[✓] Report exported to: {}", path.display()).bright_green()
                );
            }
            Err(e) => {
                eprintln!(
                    "{}",
                    format!("[✗] Failed to write report: {e}").bright_red()
                );
            }
        },
        Err(e) => {
            eprintln!(
                "{}",
                format!("[✗] Failed to serialize report: {e}").bright_red()
            );
        }
    }
}
