pub mod adhoc_signing;
pub mod dylib_injection;
pub mod env_manipulation;
pub mod lolbins;
pub mod quarantine_removal;
pub mod script_execution;
pub mod translocation;
pub mod trusted_interpreter;

use crate::common::{is_dry_run, GatecrashError, TechniqueResult};
use colored::Colorize;
use inquire::Confirm;

/// Common trait for all bypass techniques
pub trait BypassTechnique {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn check_prerequisites(&self) -> Result<(), GatecrashError>;
    fn demonstrate(&self) -> Result<String, GatecrashError>;
    fn detection_guidance(&self) -> &str;
}

/// Return all techniques in order
pub fn all_techniques() -> Vec<Box<dyn BypassTechnique>> {
    vec![
        Box::new(quarantine_removal::QuarantineRemoval),
        Box::new(trusted_interpreter::TrustedInterpreter),
        Box::new(dylib_injection::DylibInjection),
        Box::new(adhoc_signing::AdhocSigning),
        Box::new(lolbins::LolBins),
        Box::new(translocation::Translocation),
        Box::new(env_manipulation::EnvManipulation),
        Box::new(script_execution::ScriptExecution),
    ]
}

/// Interactive 3-step flow: Learn → Demonstrate → Detect
pub fn run_technique_interactive(index: usize) -> Option<TechniqueResult> {
    let techniques = all_techniques();
    let technique = techniques.get(index)?;

    println!(
        "\n{}",
        format!("═══ T{}: {} ═══", index + 1, technique.name())
            .bright_cyan()
            .bold()
    );

    // Step 1: Learn
    println!("\n{}", "📖 LEARN".bright_yellow().bold());
    println!("{}", technique.description());

    // Check prerequisites
    match technique.check_prerequisites() {
        Ok(()) => {
            println!(
                "{}",
                "  [✓] Prerequisites met".bright_green()
            );
        }
        Err(e) => {
            println!(
                "{}",
                format!("  [✗] Prerequisite failed: {e}").bright_red()
            );
            return Some(TechniqueResult {
                name: technique.name().to_string(),
                success: false,
                details: format!("Prerequisite failed: {e}"),
                detection_guidance: technique.detection_guidance().to_string(),
            });
        }
    }

    // Step 2: Demonstrate (with confirmation)
    println!("\n{}", "⚡ DEMONSTRATE".bright_yellow().bold());

    if is_dry_run() {
        println!(
            "{}",
            "  [DRY-RUN] Would execute demonstration here.".bright_yellow()
        );
        println!("\n{}", "🔍 DETECT".bright_yellow().bold());
        println!("{}", technique.detection_guidance());
        return Some(TechniqueResult {
            name: technique.name().to_string(),
            success: true,
            details: "Dry-run: skipped execution".to_string(),
            detection_guidance: technique.detection_guidance().to_string(),
        });
    }

    let proceed = Confirm::new("Execute this demonstration?")
        .with_default(true)
        .with_help_message("This uses only benign payloads")
        .prompt();

    match proceed {
        Ok(true) => {}
        _ => {
            println!("{}", "  [—] Skipped by user".bright_black());
            return Some(TechniqueResult {
                name: technique.name().to_string(),
                success: false,
                details: "Skipped by user".to_string(),
                detection_guidance: technique.detection_guidance().to_string(),
            });
        }
    }

    let result = match technique.demonstrate() {
        Ok(detail) => {
            println!(
                "{}",
                format!("  [✓] {detail}").bright_green()
            );
            TechniqueResult {
                name: technique.name().to_string(),
                success: true,
                details: detail,
                detection_guidance: technique.detection_guidance().to_string(),
            }
        }
        Err(e) => {
            println!(
                "{}",
                format!("  [✗] Failed: {e}").bright_red()
            );
            TechniqueResult {
                name: technique.name().to_string(),
                success: false,
                details: e.to_string(),
                detection_guidance: technique.detection_guidance().to_string(),
            }
        }
    };

    // Step 3: Detect
    println!("\n{}", "🔍 DETECT".bright_yellow().bold());
    println!("{}", technique.detection_guidance());

    Some(result)
}
