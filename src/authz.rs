//! Caller authorization for verbs that run their own dry run.
//!
//! A verb that needs admin to execute also needs admin to dry-run: the plan
//! itself discloses host state and probes privileged paths. Such verbs set
//! `execute_gated = false`, so the central gate does not check for them, and
//! call [`plugin_toolkit::authz::require_admin`] before any planning.

#[cfg(test)]
use plugin_toolkit::contract::CallerIdentity;
#[cfg(test)]
use plugin_toolkit::prelude::*;

/// A `ToolCtx` carrying a caller with `role`, or none, for verb tests.
#[cfg(test)]
pub(crate) fn test_ctx(role: Option<&str>) -> ToolCtx {
    use plugin_toolkit::contract::config::Config;
    use std::sync::Arc;
    let mut ctx = ToolCtx::new(Arc::new(Config::under(std::path::Path::new("/tmp"))));
    ctx.set_caller(role.map(|r| CallerIdentity {
        user_id: "1".into(),
        username: "u".into(),
        role: r.into(),
        can_mutate: true,
    }));
    ctx
}

/// A relayed call whose only identity is the host's own ambient admin.
#[cfg(test)]
pub(crate) fn relayed_host_admin_ctx() -> ToolCtx {
    let mut ctx = test_ctx(Some("admin"));
    ctx.register_service(plugin_toolkit::contract::mesh_relay::RelayingPeer(
        "peer".into(),
    ));
    ctx
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::serde_json::{self, json};

    /// Every admin verb refuses a call with no caller, a non-admin caller, and
    /// a relayed call whose only identity is the host's own, before any read.
    #[tokio::test]
    async fn every_admin_verb_refuses_a_non_admin_and_a_relayed_call() {
        macro_rules! refused {
            ($f:path, $verb:literal, $args:expr) => {
                for ctx in [
                    test_ctx(None),
                    test_ctx(Some("user")),
                    relayed_host_admin_ctx(),
                ] {
                    let args = serde_json::from_value($args).expect($verb);
                    let err = $f(args, &ctx).await.err().expect($verb);
                    let msg = err.to_string();
                    assert!(
                        msg.contains($verb) && msg.contains("permission denied"),
                        "{}: {msg}",
                        $verb
                    );
                }
            };
        }
        refused!(
            crate::host_settings_write::unraid_host_settings_set,
            "unraid.host.settings.set",
            json!({})
        );
        refused!(
            crate::mover::unraid_mover_run,
            "unraid.mover.run",
            json!({"dryRun": true})
        );
        refused!(
            crate::share_placement::unraid_share_update,
            "unraid.share.update",
            json!({"share": "media", "dryRun": true})
        );
        refused!(
            crate::vm_autostart::unraid_vm_autostart,
            "unraid.vm.autostart",
            json!({"vm": "v", "enabled": true})
        );
        refused!(
            crate::parity_control::unraid_parity_control,
            "unraid.parity.control",
            json!({})
        );
        refused!(
            crate::vm_power::unraid_vm_power,
            "unraid.vm.power",
            json!({"vm": "v", "action": "start"})
        );
        refused!(crate::vm_xml::unraid_vm_xml, "unraid.vm.xml", json!({}));
        refused!(
            crate::smb_share_write::unraid_smb_share_set,
            "unraid.smb.share.set",
            json!({"share": "media", "security": "private"})
        );
        refused!(
            crate::docker_container_delete::unraid_docker_container_delete,
            "unraid.docker.container.delete",
            json!({"name": "plex", "dryRun": true})
        );
        refused!(
            crate::docker_adopt::unraid_docker_set_icon,
            "unraid.docker.set_icon",
            json!({"name": "plex", "repo": "plex", "execute": true})
        );
        refused!(
            crate::docker_adopt::unraid_docker_adopt,
            "unraid.docker.adopt",
            json!({"name": "plex", "execute": true})
        );
    }
}
