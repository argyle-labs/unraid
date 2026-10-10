//! `unraid.vm.xml` — export libvirt domain XML for backup.
//!
//! VM definitions live in `libvirt.img`, outside the `unraid-config` backup,
//! so this returns each definition with its checksum for orca to store.
//! Admin-only. VNC/SPICE `passwd` attributes are replaced with [`REDACTED`]
//! unless `includeSecrets` is set; a redacted export restores without its
//! console password. Reads directly when permitted, otherwise through
//! [`PrivilegedOp::ReadVmXml`]; changes nothing.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use plugin_toolkit::prelude::*;

use crate::authz::require_admin;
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
    /// Return console passwords verbatim instead of redacting them.
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub include_secrets: bool,
}

pub(crate) const REDACTED: &str = "REDACTED";

/// Replace the value of every `passwd=` attribute (either quote style).
/// Returns the new text and whether anything was replaced.
pub(crate) fn redact_passwords(xml: &str) -> (String, bool) {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    let mut hit = false;
    while let Some(i) = rest.find("passwd=") {
        let (head, tail) = rest.split_at(i + "passwd=".len());
        out.push_str(head);
        let quote = tail.chars().next();
        match quote.filter(|q| *q == '"' || *q == '\'') {
            Some(q) => match tail[1..].find(q) {
                Some(end) => {
                    out.push(q);
                    out.push_str(REDACTED);
                    out.push(q);
                    rest = &tail[end + 2..];
                    hit = true;
                }
                None => {
                    rest = tail;
                    break;
                }
            },
            None => rest = tail,
        }
    }
    out.push_str(rest);
    (out, hit)
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VmXml {
    pub name: String,
    pub autostart: bool,
    pub xml: String,
    /// Hex sha256 of `xml` as returned, for checksum-verified backup.
    pub sha256: String,
    /// True when console passwords in `xml` were replaced with [`REDACTED`].
    pub redacted: bool,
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

pub(crate) fn entry(name: String, autostart: bool, raw: String, include_secrets: bool) -> VmXml {
    let (xml, redacted) = if include_secrets {
        (raw, false)
    } else {
        redact_passwords(&raw)
    };
    VmXml {
        sha256: sha256_hex(xml.as_bytes()),
        redacted,
        name,
        autostart,
        xml,
    }
}

/// Export libvirt VM definitions with checksums. Read-only.
#[orca_tool(domain = "unraid", verb = "vm.xml", role = "admin")]
async fn unraid_vm_xml(args: UnraidVmXmlArgs, ctx: &ToolCtx) -> Result<VmXmlOutput> {
    require_admin("unraid.vm.xml", ctx.caller().as_ref())?;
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
        vms.push(entry(name, autostart, xml, args.include_secrets));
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
        let e = entry("pbs".into(), true, xml.clone(), false);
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

    const GRAPHICS: &str = "<graphics type='vnc' port='-1' passwd='s3cret'/>\
<graphics type=\"spice\" passwd=\"p@ss\" autoport='yes'/>";

    #[test]
    fn console_passwords_are_redacted_by_default() {
        let e = entry("ha".into(), false, GRAPHICS.into(), false);
        assert!(e.redacted);
        assert!(!e.xml.contains("s3cret") && !e.xml.contains("p@ss"));
        assert!(e.xml.contains("passwd='REDACTED'"));
        assert!(e.xml.contains("passwd=\"REDACTED\""));
        assert!(e.xml.contains("autoport='yes'"), "rest of the tag kept");
        assert_eq!(e.sha256, sha256_hex(e.xml.as_bytes()));
    }

    #[test]
    fn include_secrets_returns_them_verbatim() {
        let e = entry("ha".into(), false, GRAPHICS.into(), true);
        assert!(!e.redacted);
        assert_eq!(e.xml, GRAPHICS);
    }

    #[test]
    fn redaction_leaves_passwordless_and_malformed_xml_alone() {
        assert_eq!(
            redact_passwords("<domain/>"),
            ("<domain/>".to_string(), false)
        );
        assert_eq!(
            redact_passwords("passwd=x"),
            ("passwd=x".to_string(), false)
        );
        assert_eq!(
            redact_passwords("passwd='open"),
            ("passwd='open".to_string(), false)
        );
    }

    #[test]
    fn requires_admin_in_the_body() {
        for role in [Some("user"), None] {
            let args = UnraidVmXmlArgs {
                vm: None,
                include_secrets: false,
            };
            let ctx = crate::authz::test_ctx(role);
            let e = plugin_toolkit::reactor::block_on(unraid_vm_xml(args, &ctx)).unwrap_err();
            assert!(e.to_string().contains("unraid.vm.xml: "), "{e}");
        }
    }
}
