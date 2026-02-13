use crate::bypass::BypassTechnique;
use crate::common::GatecrashError;
use std::io::Write;
use std::process::{Command, Stdio};

pub struct ScriptExecution;

impl BypassTechnique for ScriptExecution {
    fn name(&self) -> &str {
        "Inline Script Execution (No File on Disk)"
    }

    fn description(&self) -> &str {
        "  Application whitelists typically monitor file execution. By piping\n  \
         script content directly to an interpreter via stdin, no script file\n  \
         is written to disk, bypassing file-based detection.\n\n  \
         Examples: echo 'code' | python3, osascript <<< 'script',\n  \
         python3 -c 'inline code'\n\n  \
         This demo shows fileless execution via multiple interpreters\n  \
         using stdin piping and inline flags."
    }

    fn check_prerequisites(&self) -> Result<(), GatecrashError> {
        if which::which("bash").is_err() {
            return Err(GatecrashError::PrerequisiteNotMet(
                "bash not found".to_string(),
            ));
        }
        Ok(())
    }

    fn demonstrate(&self) -> Result<String, GatecrashError> {
        let mut results = Vec::new();

        // bash via stdin pipe
        println!("    [1/4] bash — piped stdin execution...");
        match pipe_to_interpreter("bash", "echo '[gatecrash] bash stdin execution successful'") {
            Ok(output) => {
                println!("           Output: {}", output.trim());
                results.push("bash_stdin: OK");
            }
            Err(e) => {
                println!("           Failed: {e}");
                results.push("bash_stdin: FAILED");
            }
        }

        // python3 via -c flag (inline, no file)
        if which::which("python3").is_ok() {
            println!("    [2/4] python3 — inline -c execution...");
            let output = Command::new("python3")
                .args(["-c", "print('[gatecrash] python3 inline execution successful')"])
                .output()
                .map_err(|e| GatecrashError::CommandFailed(format!("python3 -c failed: {e}")))?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("           Output: {}", stdout.trim());
            results.push("python3_inline: OK");
        } else {
            println!("    [2/4] python3 — not available, skipping");
            results.push("python3_inline: SKIPPED");
        }

        // osascript via stdin
        println!("    [3/4] osascript — piped AppleScript...");
        match pipe_to_interpreter(
            "osascript",
            "return \"[gatecrash] osascript stdin execution successful\"",
        ) {
            Ok(output) => {
                println!("           Output: {}", output.trim());
                results.push("osascript_stdin: OK");
            }
            Err(e) => {
                println!("           Failed: {e}");
                results.push("osascript_stdin: FAILED");
            }
        }

        // perl via stdin
        if which::which("perl").is_ok() {
            println!("    [4/4] perl — piped stdin execution...");
            match pipe_to_interpreter(
                "perl",
                "print \"[gatecrash] perl stdin execution successful\\n\";",
            ) {
                Ok(output) => {
                    println!("           Output: {}", output.trim());
                    results.push("perl_stdin: OK");
                }
                Err(e) => {
                    println!("           Failed: {e}");
                    results.push("perl_stdin: FAILED");
                }
            }
        } else {
            println!("    [4/4] perl — not available, skipping");
            results.push("perl_stdin: SKIPPED");
        }

        Ok(format!("Inline script execution: {}", results.join(", ")))
    }

    fn detection_guidance(&self) -> &str {
        "  Detection strategies:\n  \
         • Monitor interpreter processes receiving stdin from non-terminal sources\n  \
         • Track -c, -e flags on interpreters in process command lines\n  \
         • Endpoint Security: correlate interpreter exec events with no file read events\n  \
         • Script content is visible in /proc (on Linux) but NOT on macOS — rely on\n  \
           command-line auditing and Endpoint Security Framework\n  \
         • Alert on interpreters spawned by network-facing or automation processes\n  \
         • MITRE ATT&CK: T1059 (Command and Scripting Interpreter)"
    }
}

fn pipe_to_interpreter(interpreter: &str, code: &str) -> Result<String, GatecrashError> {
    let mut child = Command::new(interpreter)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| GatecrashError::CommandFailed(format!("Failed to spawn {interpreter}: {e}")))?;

    if let Some(ref mut stdin) = child.stdin {
        stdin
            .write_all(code.as_bytes())
            .map_err(|e| GatecrashError::Io(e))?;
    }
    // Close stdin
    drop(child.stdin.take());

    let output = child
        .wait_with_output()
        .map_err(|e| GatecrashError::CommandFailed(format!("{interpreter} wait failed: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if stdout.trim().is_empty() && !stderr.trim().is_empty() {
        Ok(stderr.to_string())
    } else {
        Ok(stdout.to_string())
    }
}
