//! `unraid.vm.autostart` — turn a libvirt VM's autostart on or off.
//!
//! The Unraid GraphQL API has no autostart mutation, so this edits what
//! `virsh autostart` edits: the `autostart/<name>.xml` symlink to the domain
//! XML. libvirtd reads it when it starts, so the change applies from the next
//! VM Manager / host start. Dry-run by default, admin required for both (see
//! [`crate::authz`]). The plugin
//! runs unprivileged, so the write goes through the privileged seam as
//! [`PrivilegedOp::SetVmAutostart`].

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use plugin_toolkit::prelude::*;

use crate::authz::require_admin;
use crate::docker_adopt::privileged::{self, PrivilegedOp};
use crate::libvirt_stack::{LibvirtStack, probe};

pub(crate) const QEMU_DIR: &str = "/etc/libvirt/qemu";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    NoOp,
    Create,
    Remove,
}

/// VM names become file names: reject separators, traversal and NUL.
pub(crate) fn validate_vm_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains(['/', '\0']) || name == "." || name == ".." {
        bail!("invalid VM name '{name}'");
    }
    Ok(())
}

fn paths(qemu_dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    (
        qemu_dir.join(format!("{name}.xml")),
        qemu_dir.join("autostart").join(format!("{name}.xml")),
    )
}

pub(crate) fn plan(qemu_dir: &Path, name: &str, enabled: bool) -> Result<Change> {
    validate_vm_name(name)?;
    let (def, link) = paths(qemu_dir, name);
    match fs::metadata(&def) {
        Ok(m) if m.is_file() => {}
        Ok(_) => bail!("{} is not a file", def.display()),
        Err(e) if e.kind() == ErrorKind::NotFound => bail!("no VM definition {}", def.display()),
        Err(e) => bail!("cannot read {}: {e} (reading it needs root)", def.display()),
    }
    let on = match fs::symlink_metadata(&link) {
        Ok(_) => true,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => bail!(
            "cannot read {}: {e} (reading it needs root)",
            link.display()
        ),
    };
    Ok(match (on, enabled) {
        (false, true) => Change::Create,
        (true, false) => Change::Remove,
        _ => Change::NoOp,
    })
}

pub(crate) fn apply(qemu_dir: &Path, name: &str, change: Change) -> Result<()> {
    let (def, link) = paths(qemu_dir, name);
    let res = match change {
        Change::NoOp => return Ok(()),
        Change::Create => fs::create_dir_all(link.parent().unwrap_or(qemu_dir))
            .and_then(|_| std::os::unix::fs::symlink(&def, &link)),
        Change::Remove => fs::remove_file(&link),
    };
    res.map_err(|e| match e.kind() {
        ErrorKind::PermissionDenied => anyhow!(
            "permission denied on {}: editing libvirt autostart needs root",
            link.display()
        ),
        _ => anyhow!("{}: {e}", link.display()),
    })
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidVmAutostartArgs {
    /// Exact VM name (the libvirt domain name).
    #[arg(long)]
    pub vm: String,
    /// Desired autostart state.
    #[arg(long)]
    pub enabled: bool,
    /// Apply the change. Without it the call only reports what it would do.
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub execute: bool,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VmAutostartOutput {
    pub vm: String,
    pub enabled: bool,
    /// False when autostart was already in the requested state.
    pub changed: bool,
    /// False for a dry run: `changed` is what would happen.
    pub executed: bool,
}

/// Set a VM's autostart flag. Dry-run unless `execute: true`; admin is
/// required for both.
#[orca_tool(
    domain = "unraid",
    verb = "vm.autostart",
    role = "admin",
    data_mutation = true,
    execute_gated = false
)]
async fn unraid_vm_autostart(
    args: UnraidVmAutostartArgs,
    ctx: &ToolCtx,
) -> Result<VmAutostartOutput> {
    require_admin("unraid.vm.autostart", ctx.caller().as_ref())?;
    if probe("/proc", "/var/run/libvirt") == LibvirtStack::ImageNotMounted {
        bail!("libvirt.img is not mounted at /etc/libvirt: VM Manager is disabled");
    }
    let change = plan(Path::new(QEMU_DIR), &args.vm, args.enabled)?;
    if args.execute && change != Change::NoOp {
        let runner =
            privileged::runner().ok_or_else(|| anyhow!(privileged::missing_runner_blocker()))?;
        runner
            .run(&PrivilegedOp::SetVmAutostart {
                name: args.vm.clone(),
                on: args.enabled,
            })
            .await?;
    }
    Ok(VmAutostartOutput {
        vm: args.vm,
        enabled: args.enabled,
        changed: change != Change::NoOp,
        executed: args.execute,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FakeRoot;

    fn qemu() -> FakeRoot {
        let r = FakeRoot::new("autostart");
        r.write("Home Assistant.xml", "<domain/>")
            .mkdir("autostart");
        r
    }

    #[test]
    fn rejects_traversal_and_separators() {
        for bad in ["", ".", "..", "a/b", "../x", "a\0b"] {
            assert!(validate_vm_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_vm_name("Home Assistant").is_ok());
    }

    #[test]
    fn plans_and_applies_create_then_remove_idempotently() {
        let r = qemu();
        let (dir, vm) = (r.path(), "Home Assistant");
        assert_eq!(plan(dir, vm, false).unwrap(), Change::NoOp);
        assert_eq!(plan(dir, vm, true).unwrap(), Change::Create);
        apply(dir, vm, Change::Create).unwrap();
        let link = dir.join("autostart/Home Assistant.xml");
        assert_eq!(
            fs::read_link(&link).unwrap(),
            dir.join("Home Assistant.xml")
        );
        assert_eq!(plan(dir, vm, true).unwrap(), Change::NoOp);
        assert_eq!(plan(dir, vm, false).unwrap(), Change::Remove);
        apply(dir, vm, Change::Remove).unwrap();
        assert!(fs::symlink_metadata(&link).is_err());
    }

    #[test]
    fn unknown_vm_is_refused() {
        let r = qemu();
        assert!(
            plan(r.path(), "pbs", true)
                .unwrap_err()
                .to_string()
                .contains("no VM")
        );
    }

    #[test]
    fn privileged_op_wire_form_is_tagged_snake_case() {
        let op = PrivilegedOp::SetVmAutostart {
            name: "pbs".into(),
            on: true,
        };
        let v = plugin_toolkit::serde_json::to_value(&op).unwrap();
        assert_eq!(v["op"], "set_vm_autostart");
        assert_eq!(v["payload"]["name"], "pbs");
        assert_eq!(v["payload"]["on"], true);
    }

    #[test]
    fn dry_run_requires_admin() {
        for role in [Some("user"), None] {
            let args = UnraidVmAutostartArgs {
                vm: "pbs".into(),
                enabled: true,
                execute: false,
            };
            let ctx = crate::authz::test_ctx(role);
            let e = plugin_toolkit::reactor::block_on(unraid_vm_autostart(args, &ctx)).unwrap_err();
            assert!(e.to_string().contains("unraid.vm.autostart: "), "{e}");
        }
    }

    #[test]
    fn unreadable_definition_is_not_reported_as_missing() {
        let r = qemu();
        // A path through a file fails with ENOTDIR, not NotFound.
        let e = plan(&r.path().join("Home Assistant.xml"), "x", true)
            .unwrap_err()
            .to_string();
        assert!(e.contains("cannot read"), "{e}");
        assert!(!e.contains("no VM definition"), "{e}");
    }
}
