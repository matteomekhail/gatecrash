use crate::common::run_command;

/// Query user-level TCC database for granted permissions
pub fn get_tcc_entries() -> Vec<String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let db_path = format!("{home}/Library/Application Support/com.apple.TCC/TCC.db");

    let query = "SELECT client, service, auth_value FROM access WHERE auth_value > 0;";

    match run_command("sqlite3", &[&db_path, query]) {
        Ok(output) => {
            if output.trim().is_empty() {
                vec!["No granted TCC entries found (or access denied)".to_string()]
            } else {
                output
                    .lines()
                    .map(|line| {
                        let parts: Vec<&str> = line.split('|').collect();
                        if parts.len() >= 3 {
                            format!(
                                "Client: {}, Service: {}, Auth: {}",
                                parts[0], parts[1], parts[2]
                            )
                        } else {
                            line.to_string()
                        }
                    })
                    .collect()
            }
        }
        Err(_) => vec!["Unable to read TCC.db (Full Disk Access required)".to_string()],
    }
}
