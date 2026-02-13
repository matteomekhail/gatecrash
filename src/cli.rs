use colored::Colorize;
use inquire::Select;

use crate::bypass;
use crate::common::{self, LabReport, ReconSummary, SystemInfo, TechniqueResult};
use crate::recon;
use crate::reporting;

#[derive(Debug, Clone)]
enum MainMenuItem {
    FullRecon,
    BypassTechniques,
    GenerateReport,
    Exit,
}

impl std::fmt::Display for MainMenuItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FullRecon => write!(f, "🔍  Full System Reconnaissance"),
            Self::BypassTechniques => write!(f, "⚡  Bypass Techniques"),
            Self::GenerateReport => write!(f, "📄  Generate Lab Report"),
            Self::Exit => write!(f, "🚪  Exit"),
        }
    }
}

pub fn run_interactive_menu() -> anyhow::Result<()> {
    let mut technique_results: Vec<TechniqueResult> = Vec::new();
    let mut recon_summary: Option<ReconSummary> = None;

    loop {
        println!("\n{}", "━".repeat(60).bright_black());
        let options = vec![
            MainMenuItem::FullRecon,
            MainMenuItem::BypassTechniques,
            MainMenuItem::GenerateReport,
            MainMenuItem::Exit,
        ];

        let selection = Select::new("Main Menu — Choose an action:", options)
            .with_help_message("Use ↑↓ arrows and Enter to select")
            .prompt();

        match selection {
            Ok(MainMenuItem::FullRecon) => {
                recon_summary = Some(run_recon());
            }
            Ok(MainMenuItem::BypassTechniques) => {
                run_bypass_menu(&mut technique_results);
            }
            Ok(MainMenuItem::GenerateReport) => {
                run_generate_report(&recon_summary, &technique_results);
            }
            Ok(MainMenuItem::Exit) => {
                println!("{}", "\n[*] Goodbye!\n".bright_cyan());
                break;
            }
            Err(_) => {
                println!("{}", "\n[*] Goodbye!\n".bright_cyan());
                break;
            }
        }
    }
    Ok(())
}

fn run_recon() -> ReconSummary {
    println!(
        "\n{}",
        "╔══════════════════════════════════════╗"
            .bright_cyan()
            .bold()
    );
    println!(
        "{}",
        "║     SYSTEM RECONNAISSANCE SCAN       ║"
            .bright_cyan()
            .bold()
    );
    println!(
        "{}",
        "╚══════════════════════════════════════╝"
            .bright_cyan()
            .bold()
    );

    let posture = recon::run_full_recon();

    println!("\n{}", "── Gatekeeper ──".bright_yellow().bold());
    println!("  Status: {}", posture.gatekeeper_status);

    println!("\n{}", "── System Integrity Protection ──".bright_yellow().bold());
    println!("  Status: {}", posture.sip_status);

    println!("\n{}", "── Quarantined Files ──".bright_yellow().bold());
    if posture.quarantined_files.is_empty() {
        println!("  No quarantined files found in scanned directories.");
    } else {
        for f in &posture.quarantined_files {
            println!("  • {}", f.bright_white());
        }
        println!(
            "  Total: {} quarantined files",
            posture.quarantined_files.len()
        );
    }

    println!("\n{}", "── TCC Database ──".bright_yellow().bold());
    if posture.tcc_entries.is_empty() {
        println!("  No TCC entries retrieved (may require Full Disk Access).");
    } else {
        for entry in &posture.tcc_entries {
            println!("  • {}", entry);
        }
    }

    println!("\n{}", "── Environment ──".bright_yellow().bold());
    println!("  OS: {}", posture.os_version);
    println!("  Kernel: {}", posture.kernel_version);
    println!("  Available Interpreters:");
    for interp in &posture.interpreters {
        println!("    ✓ {}", interp.bright_green());
    }

    ReconSummary {
        gatekeeper_enabled: posture
            .gatekeeper_status
            .to_lowercase()
            .contains("enabled")
            || posture
                .gatekeeper_status
                .to_lowercase()
                .contains("assessments enabled"),
        sip_enabled: posture.sip_status.to_lowercase().contains("enabled"),
        quarantined_files_count: posture.quarantined_files.len(),
        available_interpreters: posture.interpreters.clone(),
    }
}

#[derive(Debug, Clone)]
enum BypassMenuItem {
    Technique(usize, String),
    RunAll,
    Back,
}

impl std::fmt::Display for BypassMenuItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Technique(n, name) => write!(f, "T{n}: {name}"),
            Self::RunAll => write!(f, "⚡  Run All Techniques"),
            Self::Back => write!(f, "← Back to Main Menu"),
        }
    }
}

fn run_bypass_menu(results: &mut Vec<TechniqueResult>) {
    let techniques = bypass::all_techniques();

    loop {
        println!("\n{}", "━".repeat(60).bright_black());

        let mut options: Vec<BypassMenuItem> = techniques
            .iter()
            .enumerate()
            .map(|(i, t)| BypassMenuItem::Technique(i + 1, t.name().to_string()))
            .collect();
        options.push(BypassMenuItem::RunAll);
        options.push(BypassMenuItem::Back);

        let selection = Select::new("Bypass Techniques — Choose:", options)
            .with_help_message("Each technique follows: Learn → Demonstrate → Detect")
            .prompt();

        match selection {
            Ok(BypassMenuItem::Technique(n, _)) => {
                if let Some(result) = bypass::run_technique_interactive(n - 1) {
                    results.push(result);
                }
            }
            Ok(BypassMenuItem::RunAll) => {
                for i in 0..techniques.len() {
                    if let Some(result) = bypass::run_technique_interactive(i) {
                        results.push(result);
                    }
                }
            }
            Ok(BypassMenuItem::Back) | Err(_) => break,
        }
    }
}

fn run_generate_report(recon_summary: &Option<ReconSummary>, technique_results: &[TechniqueResult]) {
    let recon = recon_summary.clone().unwrap_or(ReconSummary {
        gatekeeper_enabled: false,
        sip_enabled: false,
        quarantined_files_count: 0,
        available_interpreters: vec![],
    });

    let env = recon::environment::get_environment_info();

    let report = LabReport {
        timestamp: chrono::Local::now().to_rfc3339(),
        system_info: SystemInfo {
            os_version: env.0,
            kernel: env.1,
            hostname: hostname(),
        },
        recon_results: recon,
        technique_results: technique_results.to_vec(),
    };

    reporting::print_terminal_report(&report);
    reporting::export_json_report(&report);
}

fn hostname() -> String {
    common::run_command("hostname", &[])
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Run in non-interactive mode
pub fn run_non_interactive(mode: &str, output: &str) -> anyhow::Result<()> {
    match mode {
        "recon" => {
            let posture = recon::run_full_recon();
            if output == "json" {
                let summary = ReconSummary {
                    gatekeeper_enabled: posture
                        .gatekeeper_status
                        .to_lowercase()
                        .contains("enabled"),
                    sip_enabled: posture.sip_status.to_lowercase().contains("enabled"),
                    quarantined_files_count: posture.quarantined_files.len(),
                    available_interpreters: posture.interpreters,
                };
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("Gatekeeper: {}", posture.gatekeeper_status);
                println!("SIP: {}", posture.sip_status);
                println!(
                    "Quarantined files: {}",
                    posture.quarantined_files.len()
                );
            }
        }
        "bypass" => {
            let techniques = bypass::all_techniques();
            let mut results = Vec::new();
            for (i, t) in techniques.iter().enumerate() {
                println!("[*] Running T{}: {}", i + 1, t.name());
                match t.demonstrate() {
                    Ok(detail) => {
                        println!("  [✓] {detail}");
                        results.push(TechniqueResult {
                            name: t.name().to_string(),
                            success: true,
                            details: detail,
                            detection_guidance: t.detection_guidance().to_string(),
                        });
                    }
                    Err(e) => {
                        println!("  [✗] {e}");
                        results.push(TechniqueResult {
                            name: t.name().to_string(),
                            success: false,
                            details: e.to_string(),
                            detection_guidance: t.detection_guidance().to_string(),
                        });
                    }
                }
            }
            if output == "json" {
                println!("{}", serde_json::to_string_pretty(&results)?);
            }
        }
        "all" => {
            run_non_interactive("recon", output)?;
            run_non_interactive("bypass", output)?;
        }
        other => {
            eprintln!("Unknown mode: {other}. Use: recon, bypass, all");
        }
    }
    Ok(())
}
