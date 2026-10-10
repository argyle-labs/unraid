//! `unraid.vm.xml` — export libvirt domain XML for backup.
//!
//! VM definitions live in `libvirt.img`, outside the `unraid-config` backup,
//! so this returns each definition with its checksum for orca to store.
//! Admin-only: domain XML can carry VNC/SPICE passwords. Reads directly when
//! permitted, otherwise through [`PrivilegedOp::ReadVmXml`]; changes nothing.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use plugin_toolkit::prelude::*;

use crate::docker_adopt::privileged::{self, PrivilegedOp};
use crate::libvirt_stack::{LibvirtStack, probe};
use crate::schema_pull::sha256_hex;
use crate::vm_autostart::{QEMU_DIR, validate_vm_name};
use crate::vm_inventory::inventory;

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidVmXmlArgs {
    /// Export only this VM; all defined VMs when omitted.
    #[arg(long)]
    #[serde(default)]
    pub vm: Option<String>,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VmXml {
    pub name: String,
    pub autostart: bool,
    pub xml: String,
    /// Hex sha256 of `xml`, for checksum-verified backup.
    pub sha256: String,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VmXmlOutput {
    pub vms: Vec<VmXml>,
}

/// Names to export: `only` (validated, must be defined) or every defined VM.
pub(crate) fn select(qemu_dir: &str, only: Option<&str>) -> Result<Vec<(String, bool)>> {
    let all: Vec<(String, bool)> = inventory(qemu_dir)
        .map_err(|e| anyhow!(e))?
        .into_iter()
        .map(|v| (v.name, v.autostart))
        .collect();
    match only {
        None => Ok(all),
        Some(name) => {
            validate_vm_name(name)?;
            let hit: Vec<_> = all.into_iter().filter(|(n, _)| n == name).collect();
            if hit.is_empty() {
                bail!("no VM named '{name}'");
            }
            Ok(hit)
        }
    }
}

/// `Ok(None)` when the file needs root to read.
pub(crate) fn read_direct(qemu_dir: &str, name: &str) -> Result<Option<String>> {
    match fs::read_to_string(Path::new(qemu_dir).join(format!("{name}.xml"))) {
        Ok(x) => Ok(Some(x)),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => Ok(None),
        Err(e) => Err(anyhow!("read {name}.xml: {e}")),
    }
}

pub(crate) fn entry(name: String, autostart: bool, xml: String) -> VmXml {
    VmXml {
        sha256: sha256_hex(xml.as_bytes()),
        name,
        autostart,
        xml,
    }
}

/// Export libvirt VM definitions with checksums. Read-only.
#[orca_tool(domain = "unraid", verb = "vm.xml", role = "admin")]
async fn unraid_vm_xml(args: UnraidVmXmlArgs, _ctx: &ToolCtx) -> Result<VmXmlOutput> {
    if probe("/proc", "/var/run/libvirt") == LibvirtStack::ImageNotMounted {
        bail!("libvirt.img is not mounted at /etc/libvirt: VM Manager is disabled");
    }
    let mut vms = Vec::new();
    for (name, autostart) in select(QEMU_DIR, args.vm.as_deref())? {
        let xml = match read_direct(QEMU_DIR, &name)? {
            Some(x) => x,
            None => {
                let runner = privileged::runner()
                    .ok_or_else(|| anyhow!(privileged::missing_runner_blocker()))?;
                runner
                    .run(&PrivilegedOp::ReadVmXml { name: name.clone() })
                    .await?
            }
        };
        vms.push(entry(name, autostart, xml));
    }
    Ok(VmXmlOutput { vms })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FakeRoot;

    fn qemu() -> FakeRoot {
        let r = FakeRoot::new("vmxml");
        r.write("pbs.xml", "<domain><name>pbs</name></domain>")
            .write("ha.xml", "<domain><name>ha</name></domain>")
            .write("autostart/pbs.xml", "");
        r
    }

    #[test]
    fn selects_all_or_one_and_refuses_unknown_or_unsafe() {
        let r = qemu();
        assert_eq!(
            select(r.str(), None).unwrap(),
            [("ha".to_string(), false), ("pbs".to_string(), true)]
        );
        assert_eq!(select(r.str(), Some("pbs")).unwrap().len(), 1);
        assert!(select(r.str(), Some("nope")).is_err());
        assert!(select(r.str(), Some("../pbs")).is_err());
    }

    #[test]
    fn reads_and_checksums_definitions() {
        let r = qemu();
        let xml = read_direct(r.str(), "pbs").unwrap().unwrap();
        let e = entry("pbs".into(), true, xml.clone());
        assert_eq!(e.xml, "<domain><name>pbs</name></domain>");
        assert_eq!(e.sha256, sha256_hex(xml.as_bytes()));
        assert_eq!(e.sha256.len(), 64);
        assert!(read_direct(r.str(), "missing").is_err());
    }

    #[test]
    fn privileged_read_op_wire_form() {
        let v =
            plugin_toolkit::serde_json::to_value(PrivilegedOp::ReadVmXml { name: "pbs".into() })
                .unwrap();
        assert_eq!(v["op"], "read_vm_xml");
        assert_eq!(v["payload"]["name"], "pbs");
    }
}
