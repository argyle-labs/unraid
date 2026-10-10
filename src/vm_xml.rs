//! `unraid.vm.xml` — export libvirt domain XML for backup.
//!
//! VM definitions live in `libvirt.img`, outside the `unraid-config` backup,
//! so this returns each definition with its checksum for orca to store.
//! Admin-only. VNC/SPICE `passwd` attributes are always replaced with
//! [`REDACTED`]: no secret is ever returned, so a restored VM needs its
//! console password set again. Reads directly when permitted, otherwise through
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
}

pub(crate) const REDACTED: &str = "REDACTED";

/// Replace the value of every `passwd` attribute (`passwd='x'`,
/// `passwd = "x"`, either quote, any spacing around `=`). Returns the new text
/// and whether anything was replaced.
pub(crate) fn redact_passwords(xml: &str) -> (String, bool) {
    let b = xml.as_bytes();
    let mut out = String::with_capacity(xml.len());
    let (mut copied, mut i, mut hit) = (0, 0, false);
    while let Some(off) = xml[i..].find("passwd") {
        let start = i + off;
        let mut j = start + "passwd".len();
        i = j;
        // Attribute name boundary: preceded by whitespace, not part of a word.
        if start == 0 || !b[start - 1].is_ascii_whitespace() {
            continue;
        }
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if b.get(j) != Some(&b'=') {
            continue;
        }
        j += 1;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        let Some(&q) = b.get(j).filter(|c| **c == b'"' || **c == b'\'') else {
            continue;
        };
        let Some(len) = xml[j + 1..].find(q as char) else {
            break;
        };
        out.push_str(&xml[copied..=j]);
        out.push_str(REDACTED);
        copied = j + 1 + len;
        i = copied + 1;
        hit = true;
    }
    out.push_str(&xml[copied..]);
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
    /// True when `xml` had console passwords, now replaced with [`REDACTED`].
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

pub(crate) fn entry(name: String, autostart: bool, raw: String) -> VmXml {
    let (xml, redacted) = redact_passwords(&raw);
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

    const GRAPHICS: &str = "<graphics type='vnc' port='-1' passwd='s3cret'/>\
<graphics type=\"spice\" passwd=\"p@ss\" autoport='yes'/>";

    #[test]
    fn console_passwords_are_redacted_by_default() {
        let e = entry("ha".into(), false, GRAPHICS.into());
        assert!(e.redacted);
        assert!(!e.xml.contains("s3cret") && !e.xml.contains("p@ss"));
        assert!(e.xml.contains("passwd='REDACTED'"));
        assert!(e.xml.contains("passwd=\"REDACTED\""));
        assert!(e.xml.contains("autoport='yes'"), "rest of the tag kept");
        assert_eq!(e.sha256, sha256_hex(e.xml.as_bytes()));
    }

    #[test]
    fn spaced_attributes_are_redacted_and_lookalikes_are_not() {
        let (x, hit) = redact_passwords("<graphics passwd = 'a b' x='1'/><g passwd\n=\"c\"/>");
        assert!(hit);
        assert_eq!(
            x,
            "<graphics passwd = 'REDACTED' x='1'/><g passwd\n=\"REDACTED\"/>"
        );
        let (x, hit) = redact_passwords("<g mypasswd='keep' passwdx='keep'/>");
        assert!(!hit);
        assert!(x.contains("mypasswd='keep'") && x.contains("passwdx='keep'"));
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
            let args = UnraidVmXmlArgs { vm: None };
            let ctx = crate::authz::test_ctx(role);
            let e = plugin_toolkit::reactor::block_on(unraid_vm_xml(args, &ctx)).unwrap_err();
            assert!(e.to_string().contains("unraid.vm.xml: "), "{e}");
        }
    }
}
