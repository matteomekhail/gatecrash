use crate::bypass::BypassTechnique;
use crate::common::GatecrashError;
use std::fs;
use std::path::PathBuf;

pub struct QuarantineRemoval;

impl QuarantineRemoval {
    fn temp_file_path() -> PathBuf {
        let tmp = std::env::temp_dir();
        tmp.join("gatecrash_quarantine_test.txt")
    }
}

impl Drop for QuarantineRemoval {
    fn drop(&mut self) {
        let path = Self::temp_file_path();
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
    }
}

impl BypassTechnique for QuarantineRemoval {
    fn name(&self) -> &str {
        "Quarantine Attribute Removal"
    }

    fn description(&self) -> &str {
        "  macOS marks files downloaded from the internet with the\n  \
         com.apple.quarantine extended attribute. Gatekeeper checks this\n  \
         attribute before allowing execution. By removing the quarantine\n  \
         attribute (via xattr -d), an attacker can bypass the Gatekeeper\n  \
         check entirely.\n\n  \
         This demo creates a test file, sets the quarantine attribute,\n  \
         verifies it exists, then removes it — simulating the bypass."
    }

    fn check_prerequisites(&self) -> Result<(), GatecrashError> {
        // xattr crate is a compile-time dependency, always available
        Ok(())
    }

    fn demonstrate(&self) -> Result<String, GatecrashError> {
        let path = Self::temp_file_path();

        // Create a test file
        fs::write(&path, "#!/bin/sh\necho 'Hello from gatecrash test'\n")
            .map_err(|e| GatecrashError::Io(e))?;

        // Set quarantine attribute (simulating a download)
        // Format: flag;epoch;app_name;uuid
        let quarantine_value = b"0083;5f3b3c00;Safari;";
        xattr::set(&path, "com.apple.quarantine", quarantine_value)
            .map_err(|e| GatecrashError::Other(format!("Failed to set quarantine xattr: {e}")))?;

        // Verify it was set
        let attrs: Vec<String> = xattr::list(&path)
            .map_err(|e| GatecrashError::Other(format!("Failed to list xattrs: {e}")))?
            .map(|a| a.to_string_lossy().to_string())
            .collect();

        let has_quarantine = attrs.iter().any(|a| a == "com.apple.quarantine");
        if !has_quarantine {
            return Err(GatecrashError::Other(
                "Quarantine attribute was not set successfully".to_string(),
            ));
        }

        println!("    Before: quarantine attribute present ✓");

        // Remove quarantine attribute (the bypass)
        xattr::remove(&path, "com.apple.quarantine")
            .map_err(|e| GatecrashError::Other(format!("Failed to remove quarantine xattr: {e}")))?;

        // Verify removal
        let attrs_after: Vec<String> = xattr::list(&path)
            .map_err(|e| GatecrashError::Other(format!("Failed to list xattrs: {e}")))?
            .map(|a| a.to_string_lossy().to_string())
            .collect();

        let still_has = attrs_after.iter().any(|a| a == "com.apple.quarantine");
        if still_has {
            return Err(GatecrashError::Other(
                "Failed to remove quarantine attribute".to_string(),
            ));
        }

        println!("    After: quarantine attribute removed ✓");

        // Cleanup
        let _ = fs::remove_file(&path);

        Ok("Successfully set and removed com.apple.quarantine attribute on test file".to_string())
    }

    fn detection_guidance(&self) -> &str {
        "  Detection strategies:\n  \
         • Monitor for xattr -d com.apple.quarantine commands via endpoint telemetry\n  \
         • Use Endpoint Security Framework (es_event_type_t: ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR)\n  \
         • MDM solutions can enforce quarantine checking regardless of xattr presence\n  \
         • Santa (Google) or other allowlisting tools operate independently of quarantine"
    }
}
