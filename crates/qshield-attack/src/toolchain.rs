//! Toolchain inventory: what analysis is genuinely possible on this host.

use std::process::Command;

/// One external tool and whether it resolved.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Tool {
    pub name: String,
    pub available: bool,
    pub path: Option<String>,
    pub purpose: String,
}

fn probe(name: &str, purpose: &str) -> Tool {
    let path = Command::new(name)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| name.to_string());
    Tool { name: name.to_string(), available: path.is_some(), path, purpose: purpose.to_string() }
}

/// Probe the tools the review named, without pretending any is installed.
pub fn inventory() -> Vec<Tool> {
    vec![
        probe("valgrind", "secret-taint / memory access analysis"),
        probe("clang", "compiler differential and constant-time analysis"),
        probe("gcc", "compiler differential"),
        Tool {
            name: "msvc".to_string(),
            available: std::path::Path::new(
                r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe",
            )
            .exists(),
            path: Some("cl.exe (MSVC 14.44)".to_string()),
            purpose: "alternative optimization levels for the same source".to_string(),
        },
        probe("dumpbin", "disassembly inspection"),
    ]
}

impl Tool {
    pub fn line(&self) -> String {
        format!("{:<10} {:<8} {}", self.name, if self.available { "FOUND" } else { "absent" }, self.purpose)
    }
}