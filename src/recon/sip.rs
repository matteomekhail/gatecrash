use crate::common::run_command;

pub fn get_sip_status() -> String {
    match run_command("csrutil", &["status"]) {
        Ok(output) => output.trim().to_string(),
        Err(e) => format!("Unable to determine SIP status: {e}"),
    }
}
