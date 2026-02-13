use crate::bypass::BypassTechnique;
use crate::common::GatecrashError;

pub struct EnvManipulation;

impl BypassTechnique for EnvManipulation {
    fn name(&self) -> &str {
        "Environment Variable Manipulation"
    }

    fn description(&self) -> &str {
        "  macOS dyld respects several environment variables that control\n  \
         library loading: DYLD_LIBRARY_PATH, DYLD_FRAMEWORK_PATH, and\n  \
         DYLD_FALLBACK_LIBRARY_PATH. By manipulating these, an attacker\n  \
         can hijack library resolution for non-hardened applications.\n\n  \
         Additionally, HOME and PATH manipulation can redirect config\n  \
         file lookups and binary resolution.\n\n  \
         This demo shows how environment variables affect process behavior\n  \
         using benign examples."
    }

    fn check_prerequisites(&self) -> Result<(), GatecrashError> {
        Ok(())
    }

    fn demonstrate(&self) -> Result<String, GatecrashError> {
        let mut results = Vec::new();

        // Show current DYLD_* variables
        println!("    [1/4] Checking current DYLD_* environment...");
        for var in &[
            "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_FALLBACK_LIBRARY_PATH",
        ] {
            let val = std::env::var(var).unwrap_or_else(|_| "(not set)".to_string());
            println!("           {var} = {val}");
        }
        results.push("env_check: OK");

        // Demonstrate PATH manipulation
        println!("    [2/4] PATH manipulation — demonstrating resolution change...");
        let tmp = std::env::temp_dir();
        let fake_bin_dir = tmp.join("gatecrash_fake_path");
        let _ = std::fs::create_dir_all(&fake_bin_dir);

        // Create a harmless fake 'whoami' that just prints a message
        let fake_binary = fake_bin_dir.join("whoami");
        std::fs::write(
            &fake_binary,
            "#!/bin/sh\necho '[gatecrash] PATH-hijacked whoami'\n",
        )
        .map_err(GatecrashError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_binary, std::fs::Permissions::from_mode(0o755))
                .map_err(GatecrashError::Io)?;
        }

        let original_path = std::env::var("PATH").unwrap_or_default();
        let manipulated_path = format!("{}:{}", fake_bin_dir.display(), original_path);

        let output = std::process::Command::new("sh")
            .args(["-c", "whoami"])
            .env("PATH", &manipulated_path)
            .output()
            .map_err(|e| GatecrashError::CommandFailed(format!("PATH test failed: {e}")))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        println!("           Result with manipulated PATH: {}", stdout.trim());
        results.push("path_manipulation: OK");

        // Cleanup fake binary
        let _ = std::fs::remove_dir_all(&fake_bin_dir);

        // Demonstrate HOME manipulation
        println!("    [3/4] HOME manipulation — config file redirection...");
        let fake_home = tmp.join("gatecrash_fake_home");
        let _ = std::fs::create_dir_all(&fake_home);

        let output = std::process::Command::new("sh")
            .args(["-c", "echo $HOME"])
            .env("HOME", fake_home.to_str().unwrap())
            .output()
            .map_err(|e| GatecrashError::CommandFailed(format!("HOME test failed: {e}")))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        println!("           Redirected HOME: {}", stdout.trim());
        results.push("home_manipulation: OK");

        let _ = std::fs::remove_dir_all(&fake_home);

        // DYLD_LIBRARY_PATH demonstration
        println!("    [4/4] DYLD_LIBRARY_PATH — showing variable propagation...");
        let output = std::process::Command::new("env")
            .env("DYLD_LIBRARY_PATH", "/tmp/gatecrash_test_lib")
            .output()
            .map_err(|e| GatecrashError::CommandFailed(format!("DYLD test failed: {e}")))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let has_dyld = stdout.contains("DYLD_LIBRARY_PATH");
        println!(
            "           DYLD_LIBRARY_PATH propagated: {}",
            if has_dyld {
                "YES (non-hardened binary)"
            } else {
                "NO (stripped by dyld for hardened binary)"
            }
        );
        results.push(if has_dyld {
            "dyld_propagation: YES"
        } else {
            "dyld_propagation: STRIPPED"
        });

        Ok(format!("Environment manipulation: {}", results.join(", ")))
    }

    fn detection_guidance(&self) -> &str {
        "  Detection strategies:\n  \
         • Monitor for DYLD_* environment variables in process context\n  \
         • Endpoint Security: ES_EVENT_TYPE_NOTIFY_EXEC captures environment\n  \
         • Alert on HOME or PATH changes in process trees\n  \
         • Harden binaries with __RESTRICT segment to ignore DYLD_* vars\n  \
         • Use Hardened Runtime entitlement (com.apple.security.cs.allow-dyld-environment-variables)\n  \
         • MITRE ATT&CK: T1574.006 (Dynamic Linker Hijacking)"
    }
}
