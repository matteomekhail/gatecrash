use crate::bypass::BypassTechnique;
use crate::common::{run_command, GatecrashError};
use std::fs;
use std::path::PathBuf;

pub struct DylibInjection;

impl DylibInjection {
    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join("gatecrash_dylib_test")
    }

    fn cleanup() {
        let dir = Self::temp_dir();
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

impl Drop for DylibInjection {
    fn drop(&mut self) {
        Self::cleanup();
    }
}

impl BypassTechnique for DylibInjection {
    fn name(&self) -> &str {
        "DYLD_INSERT_LIBRARIES Injection"
    }

    fn description(&self) -> &str {
        "  macOS allows loading dynamic libraries into processes via the\n  \
         DYLD_INSERT_LIBRARIES environment variable. This is similar to\n  \
         LD_PRELOAD on Linux. If a target binary is not hardened (no\n  \
         __RESTRICT segment, not SIP-protected), arbitrary code can run\n  \
         in its process context.\n\n  \
         This demo compiles a benign dylib that prints a message via\n  \
         __attribute__((constructor)), then injects it into /bin/echo."
    }

    fn check_prerequisites(&self) -> Result<(), GatecrashError> {
        if which::which("clang").is_err() {
            return Err(GatecrashError::PrerequisiteNotMet(
                "clang (Xcode Command Line Tools) not found".to_string(),
            ));
        }
        Ok(())
    }

    fn demonstrate(&self) -> Result<String, GatecrashError> {
        let dir = Self::temp_dir();
        fs::create_dir_all(&dir).map_err(GatecrashError::Io)?;

        let c_source = dir.join("test_dylib.c");
        let dylib_path = dir.join("test_dylib.dylib");

        // Write benign C source
        let source_code = r#"
#include <stdio.h>

__attribute__((constructor))
void gatecrash_init(void) {
    printf("[gatecrash dylib] Constructor executed — injection successful!\n");
}
"#;
        fs::write(&c_source, source_code).map_err(GatecrashError::Io)?;

        // Compile the dylib
        println!("    Compiling test dylib...");
        let compile_result = run_command(
            "clang",
            &[
                "-dynamiclib",
                "-o",
                dylib_path.to_str().unwrap(),
                c_source.to_str().unwrap(),
            ],
        );

        if let Err(e) = compile_result {
            Self::cleanup();
            return Err(GatecrashError::CommandFailed(format!(
                "Failed to compile dylib: {e}"
            )));
        }

        println!("    Compiled: {}", dylib_path.display());

        // Inject into /bin/echo (non-SIP-restricted, simple binary)
        println!("    Injecting into /bin/echo via DYLD_INSERT_LIBRARIES...");
        let output = std::process::Command::new("/bin/echo")
            .arg("gatecrash injection test")
            .env("DYLD_INSERT_LIBRARIES", dylib_path.to_str().unwrap())
            .output()
            .map_err(|e| GatecrashError::CommandFailed(format!("Injection failed: {e}")))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = format!("{stdout}{stderr}");

        println!("    Output: {}", combined.trim());

        // Cleanup
        Self::cleanup();

        if combined.contains("[gatecrash dylib]") || combined.contains("injection successful") {
            Ok("DYLD_INSERT_LIBRARIES injection succeeded — constructor executed".to_string())
        } else {
            Ok(format!(
                "Injection attempted — binary may be hardened. Output: {}",
                combined.trim()
            ))
        }
    }

    fn detection_guidance(&self) -> &str {
        "  Detection strategies:\n  \
         • Monitor for DYLD_INSERT_LIBRARIES in process environment (ES Framework)\n  \
         • Endpoint Security: ES_EVENT_TYPE_NOTIFY_EXEC includes environment variables\n  \
         • Hardened binaries (__RESTRICT segment) are immune — check your apps\n  \
         • SIP-protected binaries strip DYLD_* variables automatically\n  \
         • Alert on clang/gcc compiling .dylib files in temp directories"
    }
}
