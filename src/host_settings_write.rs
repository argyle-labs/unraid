//! `unraid.host.settings.set` — change server identity and time settings
//! through the Unraid GraphQL API.
//!
//! Identity (`name`/`comment`/`sysModel`) can only change while the array is
//! STOPPED; that is checked live before the mutation and refused otherwise.
//! Time settings (timezone, NTP) have no precondition. Execute-gated: dry-run
//! by default. Mutation documents stay out of `queries/`, where every operation
//! auto-surfaces as an ungated tool.

use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{Map, Value, json};

use crate::tools::surface_client;

const IDENTITY_DOC: &str = "mutation SetIdentity($name: String!, $comment: String, $sysModel: String) \
     { updateServerIdentity(name: $name, comment: $comment, sysModel: $sysModel) { name comment } }";

const TIME_DOC: &str = "mutation SetTime($input: UpdateSystemTimeInput!) \
     { updateSystemTime(input: $input) { timeZone useNtp ntpServers } }";

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidHostSettingsSetArgs {
    /// Server name. Required when `comment` or `sysModel` is set, since the API
    /// takes all identity fields in one call. Needs the array stopped.
    #[arg(long)]
    #[serde(default)]
    pub name: Option<String>,
    /// Server description. Needs the array stopped.
    #[arg(long)]
    #[serde(default)]
    pub comment: Option<String>,
    /// Server model. Needs the array stopped.
    #[arg(long)]
    #[serde(default)]
    pub sys_model: Option<String>,
    /// IANA timezone, e.g. `America/Los_Angeles`.
    #[arg(long)]
    #[serde(default)]
    pub time_zone: Option<String>,
    #[arg(long)]
    #[serde(default)]
    pub use_ntp: Option<bool>,
    /// Up to four NTP servers.
    #[arg(long)]
    #[serde(default)]
    pub ntp_servers: Option<Vec<String>>,
    /// Registered unraid endpoint; optional when exactly one is registered.
    #[arg(long)]
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Plan {
    /// Variables for [`IDENTITY_DOC`].
    pub identity: Option<Value>,
    /// `input` for [`TIME_DOC`].
    pub time: Option<Value>,
}

pub(crate) fn plan(a: &UnraidHostSettingsSetArgs) -> Result<Plan> {
    let identity = match (&a.name, a.comment.is_some() || a.sys_model.is_some()) {
        (Some(n), _) if n.trim().is_empty() => bail!("`name` must not be blank"),
        (Some(n), _) => Some(json!({ "name": n, "comment": a.comment, "sysModel": a.sys_model })),
        (None, true) => bail!("`name` is required with `comment`/`sysModel`"),
        (None, false) => None,
    };
    let mut t = Map::new();
    if let Some(tz) = &a.time_zone {
        if tz.trim().is_empty() || tz.contains(char::is_whitespace) {
            bail!("invalid time zone '{tz}'");
        }
        t.insert("timeZone".into(), json!(tz));
    }
    if let Some(u) = a.use_ntp {
        t.insert("useNtp".into(), json!(u));
    }
    if let Some(s) = &a.ntp_servers {
        if s.len() > 4 {
            bail!("at most 4 NTP servers, got {}", s.len());
        }
        t.insert("ntpServers".into(), json!(s));
    }
    let time = (!t.is_empty()).then_some(Value::Object(t));
    if identity.is_none() && time.is_none() {
        bail!("nothing to change: pass identity and/or time settings");
    }
    Ok(Plan { identity, time })
}

/// Identity changes need the array stopped.
pub(crate) fn identity_allowed(array_state: &str) -> Result<()> {
    if array_state == "STOPPED" {
        Ok(())
    } else {
        bail!(
            "server identity can only change with the array stopped (it is {array_state}); stop \
             the array first"
        )
    }
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct HostSettingsSetOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<Value>,
}

/// Change server identity and/or time settings. Dry-run unless `execute: true`.
#[orca_tool(
    domain = "unraid",
    verb = "host.settings.set",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn unraid_host_settings_set(
    args: UnraidHostSettingsSetArgs,
    _ctx: &ToolCtx,
) -> Result<HostSettingsSetOutput> {
    let p = plan(&args)?;
    let client = surface_client(args.endpoint, None, None, None).await?;
    let mut out = HostSettingsSetOutput {
        identity: None,
        time: None,
    };
    if let Some(vars) = p.identity {
        let state = format!("{:?}", client.array().await?.array.state);
        identity_allowed(&state)?;
        out.identity = Some(client.mutate_raw(IDENTITY_DOC, vars).await?);
    }
    if let Some(input) = p.time {
        out.time = Some(
            client
                .mutate_raw(TIME_DOC, json!({ "input": input }))
                .await?,
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> UnraidHostSettingsSetArgs {
        UnraidHostSettingsSetArgs {
            name: None,
            comment: None,
            sys_model: None,
            time_zone: None,
            use_ntp: None,
            ntp_servers: None,
            endpoint: None,
        }
    }

    #[test]
    fn time_only_plan_has_no_identity() {
        let mut a = args();
        a.time_zone = Some("America/Los_Angeles".into());
        a.use_ntp = Some(true);
        a.ntp_servers = Some(vec!["pool.ntp.org".into()]);
        let p = plan(&a).unwrap();
        assert!(p.identity.is_none());
        assert_eq!(
            p.time.unwrap(),
            json!({"timeZone": "America/Los_Angeles", "useNtp": true, "ntpServers": ["pool.ntp.org"]})
        );
    }

    #[test]
    fn identity_needs_a_name() {
        let mut a = args();
        a.comment = Some("media".into());
        assert!(
            plan(&a)
                .unwrap_err()
                .to_string()
                .contains("`name` is required")
        );
        a.name = Some("willow".into());
        let p = plan(&a).unwrap();
        assert_eq!(
            p.identity.unwrap(),
            json!({"name": "willow", "comment": "media", "sysModel": null})
        );
        a.name = Some(" ".into());
        assert!(plan(&a).is_err());
    }

    #[test]
    fn rejects_empty_and_invalid_input() {
        assert!(
            plan(&args())
                .unwrap_err()
                .to_string()
                .contains("nothing to change")
        );
        let mut a = args();
        a.time_zone = Some("America/Los Angeles".into());
        assert!(plan(&a).is_err());
        let mut a = args();
        a.ntp_servers = Some(vec!["a".into(); 5]);
        assert!(plan(&a).is_err());
    }

    #[test]
    fn identity_requires_a_stopped_array() {
        assert!(identity_allowed("STOPPED").is_ok());
        let e = identity_allowed("STARTED").unwrap_err().to_string();
        assert!(e.contains("array stopped") && e.contains("STARTED"));
    }

    #[test]
    fn documents_name_real_schema_fields() {
        let (_, schema) = crate::generated::SCHEMAS[0];
        for f in [
            "updateServerIdentity",
            "updateSystemTime",
            "UpdateSystemTimeInput",
        ] {
            assert!(schema.contains(&format!("\"{f}\"")), "{f}");
        }
        assert!(IDENTITY_DOC.contains("updateServerIdentity"));
        assert!(TIME_DOC.contains("UpdateSystemTimeInput!"));
    }
}
