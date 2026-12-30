use plugin_toolkit::contract::CallerIdentity;
use plugin_toolkit::prelude::*;

use crate::Client;
use crate::endpoint;
use crate::tools::endpoint_row;
use crate::unit_provider::{ContainerDeleteOutput, container_delete_with, endpoint_protected};

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidDockerContainerDeleteArgs {
    #[orca(description = "Container name or id.")]
    #[arg(long)]
    pub name: String,
    #[orca(description = "Stop a running container first, and act on a protected one.")]
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub force: bool,
    #[orca(description = "Validate and report what would be removed; change nothing.")]
    #[arg(long, default_value_t = false)]
    #[serde(default, alias = "dry_run")]
    pub dry_run: bool,
    #[orca(description = "Registered unraid endpoint; optional when exactly one is registered.")]
    #[arg(long)]
    #[serde(default)]
    pub endpoint: Option<String>,
}

pub(crate) async fn unraid_docker_container_delete(
    args: UnraidDockerContainerDeleteArgs,
    caller: Option<&CallerIdentity>,
) -> Result<ContainerDeleteOutput> {
    verified_admin("unraid.docker.container.delete", caller)?;
    let row = endpoint_row(args.endpoint)?;
    let protected = endpoint_protected(&row.name)?;
    let client = Client::new(endpoint::resolve_config(&row).await?);
    container_delete_with(
        &client,
        &row.name,
        &protected,
        &args.name,
        args.force,
        args.dry_run,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_requires_admin() {
        for role in [Some("user"), None] {
            let args = UnraidDockerContainerDeleteArgs {
                name: "plex".into(),
                force: false,
                dry_run: true,
                endpoint: None,
            };
            let ctx = crate::authz::test_ctx(role);
            let e = plugin_toolkit::reactor::block_on(unraid_docker_container_delete(
                args,
                ctx.as_ref(),
            ))
            .unwrap_err();
            assert!(
                e.to_string().contains("unraid.docker.container.delete: "),
                "{e}"
            );
        }
    }

    #[test]
    fn dry_run_parses_camel_and_snake_case() {
        use plugin_toolkit::serde_json::{from_value, json};
        let a: UnraidDockerContainerDeleteArgs =
            from_value(json!({"name": "plex", "dryRun": true})).unwrap();
        let b: UnraidDockerContainerDeleteArgs =
            from_value(json!({"name": "plex", "dry_run": true, "force": true})).unwrap();
        assert!(a.dry_run && !a.force);
        assert!(b.dry_run && b.force);
    }
}
