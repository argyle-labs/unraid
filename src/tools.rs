//! Unraid tool surface — `unraid.schema` covers schema management
//! (pull from a live host, drift-check against embedded). Per
//! `feedback_one_tool_per_resource`: one tool, one resource (schema),
//! actions selected via args.
//!
//! Default behaviour (no args): list embedded schema versions. With
//! `from` + `api_key`: probe the live host and either write a fresh
//! introspection JSON (`dir`) or report drift (`check_drift`).

use std::path::PathBuf;

use plugin_toolkit::prelude::*;

use crate::endpoint::{self, EndpointRow, endpoint_db};
use crate::{Client, Config, schema_pull};

/// [`Config`] for an explicit `from` override; carries this host's CSRF token
/// only when `from` is loopback.
fn from_config(from: &str, api_key: impl Into<String>, insecure: bool) -> Result<Config> {
    if from.trim().is_empty() {
        bail!("`from` must not be blank");
    }
    Ok(Config::new(from, api_key)
        .insecure(insecure)
        .csrf_token(endpoint::local_csrf(from)))
}

/// Resolve a [`Client`] for an auto-generated surface tool (`crate::surface`).
///
/// Connection selection: the named endpoint from the
/// registry (`unraid.{list,create,...}`); otherwise, when `endpoint` is omitted
/// and exactly one endpoint is registered, that sole endpoint. Anything else is
/// an error naming the fix.
pub(crate) async fn surface_client(
    endpoint: Option<String>,
    from: Option<String>,
    api_key: Option<String>,
    insecure: Option<bool>,
) -> Result<Client> {
    if from.is_some() || api_key.is_some() || insecure.is_some() {
        bail!(
            "`from`/`api_key`/`insecure` overrides are not accepted on surface tools — register an endpoint with `unraid.create`"
        );
    }
    let row = surface_endpoint(endpoint)?;
    Ok(Client::new(endpoint::resolve_config(&row).await?))
}

/// The named endpoint, or the sole registered one when `endpoint` is omitted.
pub(crate) fn surface_endpoint(endpoint: Option<String>) -> Result<EndpointRow> {
    Ok(match endpoint {
        Some(name) => endpoint_db::get(&name)?
            .ok_or_else(|| anyhow!("no unraid endpoint named `{name}` — see `unraid.list`"))?,
        None => {
            let mut all = endpoint_db::list()?;
            match all.len() {
                1 => all.remove(0),
                0 => bail!("no unraid endpoints registered — add one with `unraid.create`"),
                n => bail!("{n} unraid endpoints registered — pass `endpoint` to pick one"),
            }
        }
    })
}

#[orca_struct(args)]
pub struct UnraidSchemaArgs {
    #[orca(
        description = "Base URL of a live Unraid host (e.g. `https://tower.local`). Required to do anything other than list embedded versions."
    )]
    #[arg(long)]
    pub from: Option<String>,
    #[orca(
        description = "Unraid API key (`x-api-key` header). Required when `from` is set. Generate one in the Unraid UI under Settings → Management Access → API Keys."
    )]
    #[arg(long)]
    pub api_key: Option<String>,
    #[orca(description = "Accept self-signed TLS certificates (common on Unraid).")]
    #[arg(long, default_value_t = false)]
    pub insecure: bool,
    #[orca(
        description = "When set, report drift between the live and embedded schemas without writing the live JSON to disk. Mutually exclusive with `dir`."
    )]
    #[arg(long, default_value_t = false)]
    pub check_drift: bool,
    #[orca(
        description = "Destination directory for the pulled schema. The written file is always `<probed_version>.introspection.json`. Required when `check_drift` is false and `from` is set. The default schemas directory in the orca repo is `projects/plugins/unraid/schemas`."
    )]
    #[arg(long)]
    pub dir: Option<PathBuf>,
}

#[orca_struct]
#[derive(Debug)]
pub struct PulledSchema {
    pub version: String,
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[orca_struct]
#[derive(Debug)]
pub struct DriftReport {
    pub probed_version: String,
    #[orca(
        description = "Hex sha256 of the committed introspection JSON for `probed_version`, or `None` if no embedded schema matches."
    )]
    pub embedded_sha256: Option<String>,
    pub live_sha256: String,
    pub identical: bool,
}

#[orca_struct]
#[derive(Debug)]
pub struct UnraidSchemaOutput {
    #[orca(
        description = "Versions with a committed introspection JSON inside the `unraid-generated` crate."
    )]
    pub embedded_versions: Vec<String>,
    #[orca(description = "Present when a fresh schema was written to disk.")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pulled: Option<PulledSchema>,
    #[orca(description = "Present when `check_drift` was requested.")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift: Option<DriftReport>,
}

#[orca_tool(
    id = "01a2924d-bf15-72da-931b-2a0646f7f9c5",
    domain = "unraid",
    verb = "schema",
    role = "admin",
    description = "Inspect and refresh the Unraid GraphQL schemas used by `unraid::Client`. Without args: lists embedded versions. With `from` + `api_key`: probes a live host and either pulls a fresh introspection (when `dir` set) or reports drift (when `check_drift` set)."
)]
async fn unraid_schema(args: UnraidSchemaArgs, _ctx: &ToolCtx) -> Result<UnraidSchemaOutput> {
    let embedded_versions = crate::generated::SCHEMAS
        .iter()
        .map(|(v, _)| (*v).to_string())
        .collect();

    let Some(from) = args.from.as_deref() else {
        return Ok(UnraidSchemaOutput {
            embedded_versions,
            pulled: None,
            drift: None,
        });
    };

    let api_key = args
        .api_key
        .as_deref()
        .ok_or_else(|| anyhow!("`api_key` is required when `from` is set"))?;
    let cfg = from_config(from, api_key, args.insecure)?;

    if args.check_drift {
        if args.dir.is_some() {
            bail!("`check_drift` and `dir` are mutually exclusive");
        }
        let r = schema_pull::check_drift(cfg).await?;
        return Ok(UnraidSchemaOutput {
            embedded_versions,
            pulled: None,
            drift: Some(DriftReport {
                probed_version: r.probed_version,
                embedded_sha256: r.embedded_sha256,
                live_sha256: r.live_sha256,
                identical: r.identical,
            }),
        });
    }

    let dir = args
        .dir
        .as_deref()
        .ok_or_else(|| anyhow!("`dir` is required when `from` is set without `check_drift`"))?;
    let out = schema_pull::schema_pull(cfg, dir).await?;
    Ok(UnraidSchemaOutput {
        embedded_versions,
        pulled: Some(PulledSchema {
            version: out.version,
            path: out.path.display().to_string(),
            sha256: out.sha256,
            bytes: out.bytes,
        }),
        drift: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::contract::config::{Config as OrcaConfig, Model};
    use plugin_toolkit::prelude::{ToolCtx, json};
    use std::path::PathBuf;
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn empty_ctx() -> ToolCtx {
        ToolCtx::new(Arc::new(OrcaConfig {
            anthropic_api_key: None,
            lmstudio_url: String::new(),
            ollama_url: String::new(),
            default_model: Model::LMStudio {
                id: String::new(),
                url: String::new(),
            },
            app_dir: PathBuf::from("/tmp"),
            memory_root: PathBuf::from("/tmp"),
            db_path: PathBuf::from("/tmp/orca-unraid-schema-test.db"),
            ports: Default::default(),
        }))
    }

    #[tokio::test]
    async fn lists_embedded_versions_without_args() {
        let ctx = empty_ctx();
        let out = unraid_schema(UnraidSchemaArgs::default(), &ctx)
            .await
            .unwrap();
        assert!(out.embedded_versions.contains(&"7.3.1".to_string()));
        assert!(out.pulled.is_none());
        assert!(out.drift.is_none());
    }

    #[tokio::test]
    async fn pulls_and_writes_when_dir_set() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "vars": { "version": "7.3.1" } }
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "__schema": { "queryType": {"name": "Query"} } }
            })))
            .mount(&server)
            .await;
        let tmp = tempfile::tempdir().unwrap();
        let ctx = empty_ctx();
        let out = unraid_schema(
            UnraidSchemaArgs {
                from: Some(server.uri()),
                api_key: Some("tok".into()),
                dir: Some(tmp.path().to_path_buf()),
                ..Default::default()
            },
            &ctx,
        )
        .await
        .unwrap();
        let pulled = out.pulled.expect("pulled");
        assert_eq!(pulled.version, "7.3.1");
        assert!(pulled.path.ends_with("7.3.1.introspection.json"));
    }

    #[tokio::test]
    async fn check_drift_returns_report_without_writing() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "vars": { "version": "7.3.1" } }
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "__schema": { "queryType": {"name": "Query"} } }
            })))
            .mount(&server)
            .await;
        let ctx = empty_ctx();
        let out = unraid_schema(
            UnraidSchemaArgs {
                from: Some(server.uri()),
                api_key: Some("tok".into()),
                check_drift: true,
                ..Default::default()
            },
            &ctx,
        )
        .await
        .unwrap();
        let drift = out.drift.expect("drift");
        assert_eq!(drift.probed_version, "7.3.1");
        assert!(!drift.identical);
        assert!(drift.embedded_sha256.is_some());
    }

    #[tokio::test]
    async fn from_without_api_key_errors() {
        let ctx = empty_ctx();
        let err = unraid_schema(
            UnraidSchemaArgs {
                from: Some("http://srv".into()),
                ..Default::default()
            },
            &ctx,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("api_key"));
    }

    #[tokio::test]
    async fn blank_from_is_rejected() {
        let err = unraid_schema(
            UnraidSchemaArgs {
                from: Some("  ".into()),
                api_key: Some("tok".into()),
                check_drift: true,
                ..Default::default()
            },
            &empty_ctx(),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("`from` must not be blank"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn surface_client_rejects_connection_overrides() {
        for (endpoint, from, key, insecure) in [
            (
                None,
                Some("http://10.0.0.5".into()),
                Some("tok".into()),
                None,
            ),
            (None, Some("http://10.0.0.5".into()), None, None),
            (
                Some("tower".into()),
                Some("http://10.0.0.5".into()),
                None,
                None,
            ),
            (None, None, Some("tok".into()), None),
            (None, None, None, Some(true)),
        ] {
            let endpoint: Option<String> = endpoint;
            let from: Option<String> = from;
            let key: Option<String> = key;
            let err = surface_client(endpoint, from, key, insecure)
                .await
                .err()
                .unwrap();
            assert!(err.to_string().contains("not accepted"), "{err}");
        }
    }

    #[test]
    fn remote_from_carries_no_csrf_token() {
        let cfg = from_config("http://10.0.0.5", "tok", false).unwrap();
        assert!(cfg.csrf_token.is_none());
    }

    #[tokio::test]
    async fn check_drift_with_dir_errors() {
        let ctx = empty_ctx();
        let err = unraid_schema(
            UnraidSchemaArgs {
                from: Some("http://srv".into()),
                api_key: Some("tok".into()),
                check_drift: true,
                dir: Some(PathBuf::from("/tmp")),
                ..Default::default()
            },
            &ctx,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"));
    }
}
