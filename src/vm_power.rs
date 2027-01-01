use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{Value, json};

const ACTIONS: &[(&str, &str)] = &[
    ("start", "start"),
    ("stop", "stop"),
    ("force_stop", "forceStop"),
    ("reboot", "reboot"),
    ("pause", "pause"),
    ("resume", "resume"),
];

pub(crate) fn mutation_field(action: &str) -> Result<&'static str> {
    ACTIONS
        .iter()
        .find(|(a, _)| *a == action)
        .map(|(_, f)| *f)
        .ok_or_else(|| {
            let valid: Vec<&str> = ACTIONS.iter().map(|(a, _)| *a).collect();
            anyhow!(
                "unknown action '{action}'; expected one of {}",
                valid.join(", ")
            )
        })
}

pub(crate) fn document(field: &str) -> String {
    format!("mutation VmPower($id: PrefixedID!) {{ vm {{ {field}(id: $id) }} }}")
}

pub(crate) fn resolve_id(domains: &[(String, Option<String>)], vm: &str) -> Result<String> {
    if let Some((id, _)) = domains.iter().find(|(id, _)| id == vm) {
        return Ok(id.clone());
    }
    let named: Vec<&String> = domains
        .iter()
        .filter(|(_, n)| n.as_deref() == Some(vm))
        .map(|(id, _)| id)
        .collect();
    match named.as_slice() {
        [id] => Ok((*id).clone()),
        [] => bail!("no VM with id or name '{vm}'"),
        _ => bail!("VM name '{vm}' is ambiguous; pass its id"),
    }
}

pub(crate) fn mutation_result(data: &Value, field: &str, action: &str) -> Result<()> {
    match data["vm"][field].as_bool() {
        Some(true) => Ok(()),
        Some(false) => bail!("Unraid reported the VM {action} did not succeed"),
        None => bail!("unexpected response to vm.{field}: {data}"),
    }
}

#[orca::object(args, rename_all = "camelCase")]
pub struct UnraidVmPowerArgs {
    #[orca(description = "VM domain id or exact name.")]
    #[arg(long)]
    pub vm: String,
    #[orca(description = "start | stop | force_stop | reboot | pause | resume.")]
    #[arg(long)]
    pub action: String,
    #[orca(description = "Registered unraid endpoint; optional when exactly one is registered.")]
    #[arg(long)]
    #[orca(default)]
    pub endpoint: Option<String>,
}

#[orca::object(rename_all = "camelCase")]
pub struct VmPowerOutput {
    #[orca(description = "The VM's id.")]
    pub id: String,
    #[orca(description = "The power action sent (or that would be).")]
    pub action: String,
    #[orca(description = "False for a dry run: the VM was resolved but nothing was sent.")]
    pub executed: bool,
}

#[orca::tool(
    id = "01a2924d-bf17-7d8a-be16-e3f8f2465f89",
    domain = "unraid",
    verb = "vm.power",
    role = "admin",
    description = "Change a VM's power state. Admin is required, dry run included."
)]
pub(crate) async fn unraid_vm_power(
    args: UnraidVmPowerArgs,
    ctx: &ToolCtx,
) -> Result<VmPowerOutput> {
    require_admin("unraid.vm.power", ctx)?;
    let field = mutation_field(&args.action)?;
    let client = crate::instance::client(args.endpoint).await?;
    let domains: Vec<(String, Option<String>)> = client
        .vms()
        .await?
        .vms
        .domains
        .unwrap_or_default()
        .into_iter()
        .map(|d| (d.id, d.name))
        .collect();
    let id = resolve_id(&domains, &args.vm)?;
    if ctx.dry_run() {
        return Ok(VmPowerOutput {
            id,
            action: args.action,
            executed: false,
        });
    }
    let data = client
        .mutate_raw(&document(field), json!({ "id": id }))
        .await?;
    mutation_result(&data, field, &args.action)?;
    Ok(VmPowerOutput {
        id,
        action: args.action,
        executed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema_field_exists(type_name: &str, field: &str) -> bool {
        let (_, schema) = crate::generated::SCHEMAS[0];
        let v: plugin_toolkit::serde_json::Value =
            plugin_toolkit::serde_json::from_str(schema).unwrap();
        let types = v
            .pointer("/data/__schema/types")
            .or_else(|| v.pointer("/__schema/types"));
        types
            .and_then(|t| t.as_array())
            .and_then(|t| t.iter().find(|t| t["name"] == type_name))
            .and_then(|t| t["fields"].as_array())
            .is_some_and(|f| f.iter().any(|f| f["name"] == field))
    }

    #[test]
    fn every_action_maps_to_a_real_vm_mutation() {
        for (action, field) in ACTIONS {
            assert_eq!(mutation_field(action).unwrap(), *field);
            assert!(
                schema_field_exists("VmMutations", field),
                "{field} not in schema"
            );
        }
        assert!(mutation_field("destroy").is_err());
    }

    #[test]
    fn document_selects_the_field_with_the_id_variable() {
        assert_eq!(
            document("forceStop"),
            "mutation VmPower($id: PrefixedID!) { vm { forceStop(id: $id) } }"
        );
    }

    #[test]
    fn resolves_by_id_or_unique_name() {
        let d = vec![
            ("vm:1".to_string(), Some("pbs".to_string())),
            ("vm:2".to_string(), Some("ha".to_string())),
            ("vm:3".to_string(), Some("ha".to_string())),
        ];
        assert_eq!(resolve_id(&d, "vm:2").unwrap(), "vm:2");
        assert_eq!(resolve_id(&d, "pbs").unwrap(), "vm:1");
        assert!(
            resolve_id(&d, "ha")
                .unwrap_err()
                .to_string()
                .contains("ambiguous")
        );
        assert!(resolve_id(&d, "nope").is_err());
    }

    #[test]
    fn only_a_true_result_is_success() {
        assert!(mutation_result(&json!({"vm": {"start": true}}), "start", "start").is_ok());
        let f = mutation_result(&json!({"vm": {"start": false}}), "start", "start");
        assert!(f.unwrap_err().to_string().contains("did not succeed"));
        for bad in [
            json!(null),
            json!({"vm": null}),
            json!({"vm": {"start": "yes"}}),
        ] {
            let e = mutation_result(&bad, "start", "start")
                .unwrap_err()
                .to_string();
            assert!(e.contains("unexpected response"), "{bad}");
        }
    }

    #[test]
    fn dry_run_requires_admin() {
        for role in [Some("user"), None] {
            let args = UnraidVmPowerArgs {
                vm: "pbs".into(),
                action: "start".into(),
                endpoint: None,
            };
            let ctx = crate::authz::test_ctx(role);
            let e = plugin_toolkit::reactor::block_on(unraid_vm_power(args, &ctx)).unwrap_err();
            assert!(e.to_string().contains("unraid.vm.power: "), "{e}");
        }
    }
}
