use crate::common::run_command;

/// Get code signing info for a binary
#[allow(dead_code)]
pub fn get_codesign_info(binary_path: &str) -> String {
    match run_command("codesign", &["-dvvv", binary_path]) {
        Ok(output) => output,
        Err(e) => format!("Failed to get codesign info for {binary_path}: {e}"),
    }
}

/// Get entitlements for a binary
#[allow(dead_code)]
pub fn get_entitlements(binary_path: &str) -> String {
    match run_command("codesign", &["-d", "--entitlements", ":-", binary_path]) {
        Ok(output) => {
            if output.trim().is_empty() {
                "No entitlements found".to_string()
            } else {
                output
            }
        }
        Err(e) => format!("Failed to get entitlements: {e}"),
    }
}
