use colored::Colorize;
use inquire::Confirm;

const BANNER: &str = r#"
   ____       _        ____               _
  / ___| __ _| |_ ___ / ___|_ __ __ _ ___| |__
 | |  _ / _` | __/ _ \ |   | '__/ _` / __| '_ \
 | |_| | (_| | ||  __/ |___| | | (_| \__ \ | | |
  \____|\__,_|\__\___|\____|_|  \__,_|___/_| |_|
"#;

const DISCLAIMER: &str = r#"
╔══════════════════════════════════════════════════════════════════╗
║  EDUCATIONAL TOOL — AUTHORIZED USE ONLY                         ║
║                                                                  ║
║  This tool is designed for authorized university cybersecurity   ║
║  lab exercises. It demonstrates macOS application whitelist      ║
║  bypass techniques using BENIGN payloads only.                   ║
║                                                                  ║
║  • All demonstrations use harmless payloads (print, dialogs)     ║
║  • Temporary artifacts are automatically cleaned up              ║
║  • Every technique includes detection guidance                   ║
║                                                                  ║
║  Unauthorized use against systems you do not own or have         ║
║  explicit permission to test is ILLEGAL.                         ║
╚══════════════════════════════════════════════════════════════════╝
"#;

pub fn show_banner() {
    println!("{}", BANNER.bright_cyan().bold());
    println!(
        "{}",
        "  macOS Application Whitelist Bypass — Educational Tool"
            .bright_white()
            .bold()
    );
    println!(
        "  {}",
        "v0.1.0 — University Cybersecurity Lab".bright_black()
    );
    println!();
}

pub fn show_disclaimer_and_consent(non_interactive: bool) -> bool {
    println!("{}", DISCLAIMER.yellow());

    if non_interactive {
        println!(
            "{}",
            "[*] Non-interactive mode: consent assumed via --accept-disclaimer flag"
                .bright_yellow()
        );
        return true;
    }

    let answer = Confirm::new("Do you agree to use this tool only for authorized educational purposes?")
        .with_default(false)
        .with_help_message("Type 'y' to agree and continue, 'n' to exit")
        .prompt();

    match answer {
        Ok(true) => {
            println!(
                "\n{}",
                "[✓] Consent acknowledged. Launching...".bright_green()
            );
            true
        }
        _ => {
            println!("\n{}", "[✗] Consent not given. Exiting.".bright_red());
            false
        }
    }
}
