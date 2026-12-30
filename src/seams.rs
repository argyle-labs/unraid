//! Unit-seam kinds and actions for everything on an Unraid host beyond the
//! container lifecycle in [`crate::unit_provider`].
//!
//! Each kind is reached through the generic `unit` verbs: `detail` reads a
//! view, `update` runs a named action. An action's payload is the JSON object
//! its schema declares; the unit's id fills the payload's target field (`vm`,
//! `share`, `name`) when the payload leaves it out. Every `update` action
//! requires an admin caller before it plans anything.

use std::future::Future;

use plugin_toolkit::anyhow::{Result, anyhow, bail};
use plugin_toolkit::contract::CallerIdentity;
use plugin_toolkit::contract::unit::{
    ActionDecl, DetailArgs, ItemOutcome, KindDeclaration, UnitId, UpdateArgs, Verb, VerbDecl,
    VerbOutcome,
};
use plugin_toolkit::schemars::{JsonSchema, schema_for};
use plugin_toolkit::serde::Serialize;
use plugin_toolkit::serde::de::DeserializeOwned;
use plugin_toolkit::serde_json::{self, Map, Value};

use crate::{
    docker_adopt, docker_container_delete, host_settings_write, mover, nfs_fsid, parity_control,
    share_cache, share_placement, smb_share_write, tools, vm_autostart, vm_availability, vm_power,
    vm_xml,
};

const CONTAINER: &str = "container";
const HOST: &str = "host";
const VM: &str = "vm";
const SHARE: &str = "share";
const SHARE_CACHE: &str = "share_cache";
const MOVER: &str = "mover";
const NFS: &str = "nfs";
const DOCKER: &str = "docker";

const CONTAINER_ADOPT: &str = "adopt";
const CONTAINER_SET_ICON: &str = "set_icon";
const CONTAINER_DELETE_DEFINITION: &str = "delete_definition";

fn action<A: JsonSchema>(name: &str) -> ActionDecl {
    ActionDecl {
        action: name.into(),
        payload_schema: Some(schema_for!(A)),
        response_schema: None,
    }
}

fn update(actions: Vec<ActionDecl>) -> VerbDecl {
    VerbDecl {
        verb: Verb::Update,
        query_schema: None,
        actions,
    }
}

/// Update actions the `container` kind carries on top of its lifecycle ones.
pub(crate) fn container_actions() -> Vec<ActionDecl> {
    vec![
        action::<docker_adopt::UnraidDockerAdoptArgs>(CONTAINER_ADOPT),
        action::<docker_adopt::UnraidDockerSetIconArgs>(CONTAINER_SET_ICON),
        action::<docker_container_delete::UnraidDockerContainerDeleteArgs>(
            CONTAINER_DELETE_DEFINITION,
        ),
    ]
}

pub(crate) fn declarations() -> Vec<KindDeclaration> {
    vec![
        KindDeclaration::new(
            HOST,
            vec![update(vec![
                action::<host_settings_write::UnraidHostSettingsSetArgs>("settings"),
                action::<parity_control::UnraidParityControlArgs>("parity"),
                action::<mover::UnraidMoverRunArgs>("mover"),
                action::<tools::UnraidSchemaArgs>("schema"),
            ])],
        ),
        KindDeclaration::new(
            VM,
            vec![
                VerbDecl::detail(),
                update(vec![
                    action::<vm_power::UnraidVmPowerArgs>("power"),
                    action::<vm_autostart::UnraidVmAutostartArgs>("autostart"),
                    action::<vm_xml::UnraidVmXmlArgs>("xml"),
                ]),
            ],
        ),
        KindDeclaration::new(
            SHARE,
            vec![
                VerbDecl::detail(),
                update(vec![
                    action::<share_placement::UnraidShareUpdateArgs>("placement"),
                    action::<smb_share_write::UnraidSmbShareSetArgs>("smb"),
                ]),
            ],
        ),
        KindDeclaration::new(SHARE_CACHE, vec![VerbDecl::detail()]),
        KindDeclaration::new(MOVER, vec![VerbDecl::detail()]),
        KindDeclaration::new(NFS, vec![VerbDecl::detail()]),
        KindDeclaration::new(DOCKER, vec![VerbDecl::detail()]),
    ]
}

/// Whether `kind`/`action` is an update this module answers rather than the
/// container lifecycle.
pub(crate) fn handles_update(kind: &str, action: &str) -> bool {
    kind != CONTAINER
        || matches!(
            action,
            CONTAINER_ADOPT | CONTAINER_SET_ICON | CONTAINER_DELETE_DEFINITION
        )
}

/// The payload object with `field` set to `target` when the payload omits it.
fn payload_object(raw: Option<&str>, field: Option<(&str, &str)>) -> Result<Value> {
    let mut object = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Map::new(),
        Some(raw) => match serde_json::from_str(raw)? {
            Value::Object(o) => o,
            _ => bail!("payload must be a JSON object"),
        },
    };
    if let Some((field, target)) = field {
        object
            .entry(field)
            .or_insert_with(|| Value::String(target.to_owned()));
    }
    Ok(Value::Object(object))
}

async fn run<A, O, Fut>(
    id: UnitId,
    raw: Option<&str>,
    field: Option<(&str, &str)>,
    verb: impl FnOnce(A) -> Fut,
) -> Result<VerbOutcome>
where
    A: DeserializeOwned,
    O: Serialize,
    Fut: Future<Output = Result<O>>,
{
    let args: A = serde_json::from_value(payload_object(raw, field)?)
        .map_err(|e| anyhow!("{} payload: {e}", id.kind))?;
    let out = verb(args).await?;
    Ok(VerbOutcome::Item(ItemOutcome::new(
        id,
        serde_json::to_string(&out)?,
    )))
}

pub(crate) async fn detail(args: DetailArgs) -> Result<VerbOutcome> {
    let target = args.id.id.clone();
    let raw = args.query.extra.as_deref();
    let kind = args.id.kind.clone();
    let id = args.id;
    match kind.as_str() {
        VM => run(id, raw, None, vm_availability::unraid_vm_availability).await,
        SHARE => {
            run(
                id,
                raw,
                Some(("share", target.as_str())),
                share_placement::unraid_share_detail,
            )
            .await
        }
        SHARE_CACHE => run(id, raw, None, share_cache::unraid_share_cache).await,
        MOVER => run(id, raw, None, mover::unraid_mover_status).await,
        NFS => run(id, raw, None, |a| nfs_fsid::unraid_nfs_fsids(a, None)).await,
        DOCKER => run(id, raw, None, docker_adopt::unraid_docker_status).await,
        other => bail!("unraid has no `{other}` kind to detail"),
    }
}

pub(crate) async fn update(args: UpdateArgs) -> Result<VerbOutcome> {
    let caller: Option<&CallerIdentity> = args.caller.as_ref();
    let subject = format!("unraid {} {}", args.id.kind, args.action);
    plugin_toolkit::authz::require_caller_admin(&subject, caller)?;
    let target = args.id.id.clone();
    let name = args.id.name.clone();
    let raw = args.payload.as_deref();
    let kind = args.id.kind.clone();
    let id = args.id.clone();
    match (kind.as_str(), args.action.as_str()) {
        (HOST, "settings") => {
            run(id, raw, None, |a| {
                host_settings_write::unraid_host_settings_set(a, caller)
            })
            .await
        }
        (HOST, "parity") => {
            run(id, raw, None, |a| {
                parity_control::unraid_parity_control(a, caller)
            })
            .await
        }
        (HOST, "mover") => run(id, raw, None, |a| mover::unraid_mover_run(a, caller)).await,
        (HOST, "schema") => run(id, raw, None, tools::unraid_schema).await,
        (VM, "power") => {
            run(id, raw, Some(("vm", target.as_str())), |a| {
                vm_power::unraid_vm_power(a, caller)
            })
            .await
        }
        (VM, "autostart") => {
            run(id, raw, Some(("vm", target.as_str())), |a| {
                vm_autostart::unraid_vm_autostart(a, caller)
            })
            .await
        }
        (VM, "xml") => {
            run(id, raw, Some(("vm", target.as_str())), |a| {
                vm_xml::unraid_vm_xml(a, caller)
            })
            .await
        }
        (SHARE, "placement") => {
            run(id, raw, Some(("share", target.as_str())), |a| {
                share_placement::unraid_share_update(a, caller)
            })
            .await
        }
        (SHARE, "smb") => {
            run(id, raw, Some(("share", target.as_str())), |a| {
                smb_share_write::unraid_smb_share_set(a, caller)
            })
            .await
        }
        (CONTAINER, CONTAINER_ADOPT) => {
            run(id, raw, Some(("name", name.as_str())), |a| {
                docker_adopt::unraid_docker_adopt(a, caller)
            })
            .await
        }
        (CONTAINER, CONTAINER_SET_ICON) => {
            run(id, raw, Some(("name", name.as_str())), |a| {
                docker_adopt::unraid_docker_set_icon(a, caller)
            })
            .await
        }
        (CONTAINER, CONTAINER_DELETE_DEFINITION) => {
            run(id, raw, Some(("name", name.as_str())), |a| {
                docker_container_delete::unraid_docker_container_delete(a, caller)
            })
            .await
        }
        (kind, action) => bail!("unraid `{kind}` has no `{action}` action"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_target_fills_only_a_missing_field() {
        assert_eq!(
            payload_object(None, Some(("vm", "win11"))).unwrap(),
            serde_json::json!({"vm": "win11"})
        );
        assert_eq!(
            payload_object(
                Some(r#"{"vm":"other","execute":true}"#),
                Some(("vm", "win11"))
            )
            .unwrap(),
            serde_json::json!({"vm": "other", "execute": true})
        );
        assert!(payload_object(Some("[1]"), None).is_err());
    }

    #[test]
    fn container_lifecycle_actions_stay_with_the_container_provider() {
        assert!(!handles_update(CONTAINER, "start"));
        assert!(handles_update(CONTAINER, CONTAINER_ADOPT));
        assert!(handles_update(VM, "power"));
    }

    #[tokio::test]
    async fn every_update_action_refuses_a_non_admin() {
        for kind in declarations() {
            for verb in kind.verbs.iter().filter(|v| v.verb == Verb::Update) {
                for decl in &verb.actions {
                    let err = update(UpdateArgs {
                        id: UnitId {
                            manager: "unraid".into(),
                            kind: kind.kind.clone(),
                            id: "x".into(),
                            name: "x".into(),
                        },
                        action: decl.action.clone(),
                        payload: None,
                        caller: crate::authz::test_ctx(Some("user")),
                    })
                    .await
                    .unwrap_err();
                    assert!(err.to_string().contains("permission denied"), "{err}");
                }
            }
        }
    }
}
