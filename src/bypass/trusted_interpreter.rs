use crate::bypass::BypassTechnique;
use crate::common::{run_command, GatecrashError};

pub struct TrustedInterpreter;

impl BypassTechnique for TrustedInterpreter {
    fn name(&self) -> &str {
        "Trusted Interpreter Execution"
    }

    fn description(&self) -> &str {
        "  Apple-signed interpreters (osascript, python3, swift) are trusted\n  \
         by Gatekeeper and can execute arbitrary code. An attacker can use\n  \
         these pre-installed, Apple-signed binaries to run payloads without\n  \
         triggering Gatekeeper, since the interpreter itself is already\n  \
         trusted.\n\n  \
         This demo executes benign code via osascript, python3, and swift."
    }

    fn check_prerequisites(&self) -> Result<(), GatecrashError> {
        if which::which("osascript").is_err() {
            return Err(GatecrashError::PrerequisiteNotMet(
                "osascript not found".to_string(),
            ));
        }
        Ok(())
    }

    fn demonstrate(&self) -> Result<String, GatecrashError> {
        let mut results = Vec::new();

        // osascript
        println!("    [1/3] osascript: Executing AppleScript...");
        match run_command(
            "osascript",
            &["-e", "return \"Hello from osascript — gatecrash test\""],
        ) {
            Ok(output) => {
                println!("           Output: {}", output.trim());
                results.push("osascript: OK");
            }
            Err(e) => {
                println!("           Failed: {e}");
                results.push("osascript: FAILED");
            }
        }

        // python3
        if which::which("python3").is_ok() {
            println!("    [2/3] python3: Executing Python...");
            match run_command(
                "python3",
                &["-c", "print('Hello from python3 — gatecrash test')"],
            ) {
                Ok(output) => {
                    println!("           Output: {}", output.trim());
                    results.push("python3: OK");
                }
                Err(e) => {
                    println!("           Failed: {e}");
                    results.push("python3: FAILED");
                }
            }
        } else {
            println!("    [2/3] python3: Not available, skipping");
            results.push("python3: SKIPPED");
        }

        // swift
        if which::which("swift").is_ok() {
            println!("    [3/3] swift: Executing Swift...");
            match run_command(
                "swift",
                &["-e", "print(\"Hello from swift — gatecrash test\")"],
            ) {
                Ok(output) => {
                    println!("           Output: {}", output.trim());
                    results.push("swift: OK");
                }
                Err(e) => {
                    println!("           Failed: {e}");
                    results.push("swift: FAILED");
                }
            }
        } else {
            println!("    [3/3] swift: Not available, skipping");
            results.push("swift: SKIPPED");
        }

        Ok(format!("Interpreter results: {}", results.join(", ")))
    }

    fn detection_guidance(&self) -> &str {
        "  Detection strategies:\n  \
         • Monitor process execution trees for interpreters spawned by unexpected parents\n  \
         • Use Endpoint Security Framework to track osascript, python3, swift invocations\n  \
         • Alert on interpreters executing inline code (-e, -c flags) from non-terminal parents\n  \
         • Santa/allowlisting can restrict which parent processes may invoke interpreters\n  \
         • EDR solutions should correlate interpreter execution with file write events"
    }
}
