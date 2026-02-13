mod banner;
mod bypass;
mod cli;
mod common;
mod recon;
mod reporting;

use clap::Parser;
use common::DRY_RUN;
use std::sync::atomic::Ordering;

#[derive(Parser, Debug)]
#[command(
    name = "gatecrash",
    about = "macOS Application Whitelist Bypass — Educational Tool",
    version
)]
struct Args {
    /// Run in non-interactive mode
    #[arg(long)]
    non_interactive: bool,

    /// Mode for non-interactive: recon, bypass, all
    #[arg(short, long, default_value = "all")]
    mode: String,

    /// Output format: text, json
    #[arg(short, long, default_value = "text")]
    output: String,

    /// Dry-run mode: show what would happen without executing
    #[arg(long)]
    dry_run: bool,

    /// Accept disclaimer without interactive prompt (for non-interactive mode)
    #[arg(long)]
    accept_disclaimer: bool,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Set global dry-run flag
    if args.dry_run {
        DRY_RUN.store(true, Ordering::Relaxed);
    }

    // Setup Ctrl+C handler
    let _running = common::setup_ctrlc_handler();

    // Show banner
    banner::show_banner();

    // Consent gate
    let consented = if args.non_interactive {
        if args.accept_disclaimer {
            banner::show_disclaimer_and_consent(true)
        } else {
            eprintln!("[!] Non-interactive mode requires --accept-disclaimer flag.");
            return Ok(());
        }
    } else {
        banner::show_disclaimer_and_consent(false)
    };

    if !consented {
        return Ok(());
    }

    if args.dry_run {
        println!(
            "\n{}",
            colored::Colorize::bright_yellow("[!] DRY-RUN MODE: No changes will be made to the system.")
        );
    }

    // Route to interactive or non-interactive
    if args.non_interactive {
        cli::run_non_interactive(&args.mode, &args.output)?;
    } else {
        cli::run_interactive_menu()?;
    }

    Ok(())
}
