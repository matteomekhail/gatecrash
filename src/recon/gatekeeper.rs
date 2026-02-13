use crate::common::run_command;

pub fn get_gatekeeper_status() -> String {
    match run_command("spctl", &["--status"]) {
        Ok(output) => output.trim().to_string(),
        Err(e) => format!("Unable to determine Gatekeeper status: {e}"),
    }
}

pub fn get_gatekeeper_rules() -> Vec<String> {
    match run_command("spctl", &["--list"]) {
        Ok(output) => output.lines().map(|l| l.to_string()).collect(),
        Err(_) => vec!["Unable to retrieve Gatekeeper rules (may need sudo)".to_string()],
    }
}
