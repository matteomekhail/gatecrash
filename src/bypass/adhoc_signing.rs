use crate::bypass::BypassTechnique;
use crate::common::{run_command, GatecrashError};
use std::fs;
use std::path::PathBuf;

pub struct AdhocSigning;

impl AdhocSigning {
    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join("gatecrash_signing_test")
    }

    fn cleanup() {
        let dir = Self::temp_dir();
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

impl Drop for AdhocSigning {
    fn drop(&mut self) {
        Self::cleanup();
    }
}

impl BypassTechnique for AdhocSigning {
    fn name(&self) -> &str {
        "Ad-hoc Code Signing"
    }

    fn description(&self) -> &str {
        "  macOS requires code signatures for execution. Ad-hoc signing\n  \
         (codesign -s -) creates a signature without an Apple identity.\n  \
         While Gatekeeper's spctl --assess will reject ad-hoc signed\n  \
         binaries, codesign -v will validate them as properly signed.\n  \
         This discrepancy can be exploited in environments that check\n  \
         codesign but not spctl.\n\n  \
         This demo compiles a simple binary, signs it ad-hoc, and shows\n  \
         the difference between spctl and codesign verification."
    }

    fn check_prerequisites(&self) -> Result<(), GatecrashError> {
        if which::which("clang").is_err() {
            return Err(GatecrashError::PrerequisiteNotMet(
                "clang not found".to_string(),
            ));
        }
        if which::which("codesign").is_err() {
            return Err(GatecrashError::PrerequisiteNotMet(
                "codesign not found".to_string(),
            ));
        }
        Ok(())
    }

    fn demonstrate(&self) -> Result<String, GatecrashError> {
        let dir = Self::temp_dir();
        fs::create_dir_all(&dir).map_err(GatecrashError::Io)?;

        let c_source = dir.join("test_binary.c");
        let binary_path = dir.join("test_binary");

        // Write simple C program
        fs::write(
            &c_source,
            "#include <stdio.h>\nint main() { printf(\"Hello from ad-hoc signed binary!\\n\"); return 0; }\n",
        )
        .map_err(GatecrashError::Io)?;

        // Compile
        println!("    Compiling test binary...");
        run_command(
            "clang",
            &[
                "-o",
                binary_path.to_str().unwrap(),
                c_source.to_str().unwrap(),
            ],
        )
        .map_err(|e| GatecrashError::CommandFailed(format!("Compile failed: {e}")))?;

        // Strip existing signature
        println!("    Stripping existing signature...");
        let _ = run_command("codesign", &["--remove-signature", binary_path.to_str().unwrap()]);

        // Ad-hoc sign
        println!("    Applying ad-hoc signature (codesign -s -)...");
        run_command("codesign", &["-s", "-", binary_path.to_str().unwrap()])
            .map_err(|e| GatecrashError::CommandFailed(format!("Ad-hoc signing failed: {e}")))?;

        // Verify with codesign -v
        println!("    Verifying with codesign -v...");
        let codesign_result =
            run_command("codesign", &["-v", binary_path.to_str().unwrap()]);
        let codesign_ok = codesign_result.is_ok();
        println!(
            "      codesign -v: {}",
            if codesign_ok { "VALID ✓" } else { "INVALID ✗" }
        );

        // Verify with spctl --assess
        println!("    Verifying with spctl --assess...");
        let spctl_output = std::process::Command::new("spctl")
            .args(["--assess", "--type", "execute", binary_path.to_str().unwrap()])
            .output();
        let spctl_ok = spctl_output.map(|o| o.status.success()).unwrap_or(false);
        println!(
            "      spctl --assess: {}",
            if spctl_ok {
                "ACCEPTED ✓"
            } else {
                "REJECTED ✗ (expected)"
            }
        );

        // Execute the binary
        println!("    Executing ad-hoc signed binary...");
        match run_command(binary_path.to_str().unwrap(), &[]) {
            Ok(output) => println!("      Output: {}", output.trim()),
            Err(e) => println!("      Execution failed: {e}"),
        }

        Self::cleanup();

        Ok(format!(
            "Ad-hoc signing: codesign -v={}, spctl --assess={} — demonstrates verification gap",
            if codesign_ok { "valid" } else { "invalid" },
            if spctl_ok { "accepted" } else { "rejected" }
        ))
    }

    fn detection_guidance(&self) -> &str {
        "  Detection strategies:\n  \
         • Always use spctl --assess (not just codesign -v) for security decisions\n  \
         • Monitor for codesign -s - (ad-hoc signing) in process logs\n  \
         • Check for AdHoc flag in code signatures: codesign -dvv shows 'Signature=adhoc'\n  \
         • Santa and other tools can enforce Team ID requirements, blocking ad-hoc binaries\n  \
         • Endpoint Security Framework tracks code signing events"
    }
}
