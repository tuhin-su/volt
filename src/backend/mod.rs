pub mod kvm;
pub mod podman;

use anyhow::{bail, Result};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendKind {
    Sandbox,
    Podman,
    Kvm,
}

impl Default for BackendKind {
    fn default() -> Self {
        Self::Sandbox
    }
}

impl BackendKind {
    pub fn parse(input: &str) -> Result<Self> {
        match input.trim().to_lowercase().as_str() {
            "" | "sandbox" | "bwrap" => Ok(Self::Sandbox),
            "podman" | "oci" | "container" => Ok(Self::Podman),
            "kvm" | "qemu" | "vm" => Ok(Self::Kvm),
            other => bail!(
                "Unsupported backend '{}'. Supported: sandbox, podman, kvm (alias: qemu)",
                other
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Podman => "podman",
            Self::Kvm => "kvm",
        }
    }
}
