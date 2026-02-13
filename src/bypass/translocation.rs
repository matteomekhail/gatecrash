use crate::bypass::BypassTechnique;
use crate::common::GatecrashError;
use std::fs;
use std::path::PathBuf;

pub struct Translocation;

impl Translocation {
    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join("gatecrash_translocation_test")
    }

    fn cleanup() {
        let dir = Self::temp_dir();
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

impl Drop for Translocation {
    fn drop(&mut self) {
        Self::cleanup();
    }
}

impl BypassTechnique for Translocation {
    fn name(&self) -> &str {
        "App Translocation Bypass"
    }

    fn description(&self) -> &str {
        "  App Translocation (introduced in macOS 10.12) moves quarantined apps\n  \
         to a random read-only location before execution, preventing them from\n  \
         accessing relative resources. This is triggered when an app has the\n  \
         com.apple.quarantine attribute and is launched from certain locations\n  \
         (e.g., ~/Downloads).\n\n  \
         Bypass: Removing the quarantine attribute before launch prevents\n  \
         translocation. Moving the app with Finder (which strips quarantine)\n  \
         also bypasses it.\n\n  \
         This demo creates a test .app bundle, sets quarantine, shows\n  \
         translocation would apply, then removes quarantine to bypass it."
    }

    fn check_prerequisites(&self) -> Result<(), GatecrashError> {
        Ok(())
    }

    fn demonstrate(&self) -> Result<String, GatecrashError> {
        let dir = Self::temp_dir();
        let app_dir = dir.join("TestApp.app/Contents/MacOS");
        fs::create_dir_all(&app_dir).map_err(GatecrashError::Io)?;

        // Create minimal app structure
        let plist_dir = dir.join("TestApp.app/Contents");
        fs::write(
            plist_dir.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>TestApp</string>
    <key>CFBundleIdentifier</key>
    <string>com.gatecrash.test</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
</dict>
</plist>"#,
        )
        .map_err(GatecrashError::Io)?;

        let binary_path = app_dir.join("TestApp");
        fs::write(&binary_path, "#!/bin/sh\necho 'TestApp executed'\n")
            .map_err(GatecrashError::Io)?;

        // Make executable
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&binary_path, fs::Permissions::from_mode(0o755))
                .map_err(GatecrashError::Io)?;
        }

        let app_path = dir.join("TestApp.app");

        // Set quarantine attribute
        println!("    Setting quarantine attribute on TestApp.app...");
        xattr::set(&app_path, "com.apple.quarantine", b"0083;5f3b3c00;Safari;")
            .map_err(|e| GatecrashError::Other(format!("Failed to set quarantine: {e}")))?;

        // Check quarantine exists
        let has_q = xattr::list(&app_path)
            .map(|attrs| {
                attrs
                    .map(|a| a.to_string_lossy().to_string())
                    .any(|a| a == "com.apple.quarantine")
            })
            .unwrap_or(false);
        println!(
            "    Quarantine present: {} (translocation WOULD apply)",
            if has_q { "YES" } else { "NO" }
        );

        // Remove quarantine (bypass)
        println!("    Removing quarantine to bypass translocation...");
        xattr::remove(&app_path, "com.apple.quarantine")
            .map_err(|e| GatecrashError::Other(format!("Failed to remove quarantine: {e}")))?;

        let still_has = xattr::list(&app_path)
            .map(|attrs| {
                attrs
                    .map(|a| a.to_string_lossy().to_string())
                    .any(|a| a == "com.apple.quarantine")
            })
            .unwrap_or(false);
        println!(
            "    Quarantine present: {} (translocation will NOT apply)",
            if still_has { "YES" } else { "NO" }
        );

        Self::cleanup();

        Ok("Demonstrated App Translocation bypass via quarantine attribute removal".to_string())
    }

    fn detection_guidance(&self) -> &str {
        "  Detection strategies:\n  \
         • Monitor quarantine attribute removal on .app bundles in Downloads\n  \
         • Track apps that were never translocated despite originating from internet\n  \
         • Endpoint Security: ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR on .app bundles\n  \
         • MDM: Enforce app installation only through managed channels\n  \
         • Log apps launched from ~/Downloads without translocation prefix\n  \
         • MITRE ATT&CK: T1553.001 (Gatekeeper Bypass)"
    }
}
