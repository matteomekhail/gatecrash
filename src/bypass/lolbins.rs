use crate::bypass::BypassTechnique;
use crate::common::{run_command, GatecrashError};

pub struct LolBins;

impl BypassTechnique for LolBins {
    fn name(&self) -> &str {
        "Living-off-the-Land Binaries (LOLBins)"
    }

    fn description(&self) -> &str {
        "  LOLBins are legitimate, pre-installed system binaries that can be\n  \
         abused for unintended purposes. On macOS, many Apple-signed utilities\n  \
         can download files, execute code, or manipulate the system in ways\n  \
         that bypass application whitelists.\n\n  \
         This demo shows benign usage of several LOLBins:\n  \
         • osascript — execute AppleScript/JXA\n  \
         • curl — download from URLs\n  \
         • open — launch applications\n  \
         • osacompile — compile AppleScript to .app\n  \
         • ditto — archive/extract files\n  \
         • sqlite3 — query databases"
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

        // osascript — display notification
        println!("    [1/5] osascript — display dialog...");
        match run_command(
            "osascript",
            &["-e", "display notification \"Gatecrash LOLBin test\" with title \"LOLBin Demo\""],
        ) {
            Ok(_) => {
                println!("           Notification sent ✓");
                results.push("osascript: OK");
            }
            Err(e) => {
                println!("           Failed: {e}");
                results.push("osascript: FAILED");
            }
        }

        // curl — fetch headers only (benign)
        println!("    [2/5] curl — fetch HTTP headers...");
        match run_command("curl", &["-sI", "--max-time", "5", "https://example.com"]) {
            Ok(output) => {
                let first_line = output.lines().next().unwrap_or("(no output)");
                println!("           Response: {first_line}");
                results.push("curl: OK");
            }
            Err(e) => {
                println!("           Failed: {e}");
                results.push("curl: FAILED");
            }
        }

        // open — launch Calculator
        println!("    [3/5] open — launch Calculator.app...");
        match run_command("open", &["-a", "Calculator"]) {
            Ok(_) => {
                println!("           Calculator launched ✓");
                results.push("open: OK");
            }
            Err(e) => {
                println!("           Failed: {e}");
                results.push("open: FAILED");
            }
        }

        // ditto — create and extract a test archive
        println!("    [4/5] ditto — archive test...");
        let tmp = std::env::temp_dir();
        let src = tmp.join("gatecrash_ditto_src");
        let archive = tmp.join("gatecrash_ditto.cpio");
        let _ = std::fs::create_dir_all(&src);
        let _ = std::fs::write(src.join("test.txt"), "gatecrash ditto test");
        match run_command(
            "ditto",
            &[
                "-c",
                "-k",
                src.to_str().unwrap(),
                archive.to_str().unwrap(),
            ],
        ) {
            Ok(_) => {
                println!("           Archive created ✓");
                results.push("ditto: OK");
            }
            Err(e) => {
                println!("           Failed: {e}");
                results.push("ditto: FAILED");
            }
        }
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_file(&archive);

        // sqlite3 — benign in-memory query
        println!("    [5/5] sqlite3 — in-memory query...");
        match run_command(
            "sqlite3",
            &[":memory:", "SELECT 'gatecrash_lolbin_test';"],
        ) {
            Ok(output) => {
                println!("           Output: {}", output.trim());
                results.push("sqlite3: OK");
            }
            Err(e) => {
                println!("           Failed: {e}");
                results.push("sqlite3: FAILED");
            }
        }

        Ok(format!("LOLBin results: {}", results.join(", ")))
    }

    fn detection_guidance(&self) -> &str {
        "  Detection strategies:\n  \
         • Monitor command-line arguments of system binaries for suspicious patterns\n  \
         • osascript executing code from non-user-initiated contexts is high signal\n  \
         • curl/wget downloading to /tmp or executing piped output is suspicious\n  \
         • 'open' launching apps programmatically from scripts warrants investigation\n  \
         • Track ditto/hdiutil creating archives in temp directories\n  \
         • Unified Logging: log stream --predicate for process events\n  \
         • MITRE ATT&CK: T1059.002 (AppleScript), T1105 (Ingress Tool Transfer)"
    }
}
