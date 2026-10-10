//! `unraid.parity.control` — start, pause, resume or cancel a parity check
//! through the Unraid GraphQL `parityCheck { ... }` mutations.
//!
//! Pausing is the immediate relief when a check starves share I/O (see the
//! `parity-io-starvation` finding). Execute-gated: dry-run by default.
//! `start` is a read-only check; writing parity corrections is the separate
//! `start_correcting` action, so an invalid action/flag combination cannot be
//! expressed and is rejected when the arguments are parsed, dry run included.

use plugin_toolkit::clap;
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{Value, json};

use crate::tools::surface_client;

#[derive(
    clap::ValueEnum,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "snake_case")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub enum ParityAction {
    /// Start a read-only parity check.
    Start,
    /// Start a check that writes corrections to parity.
    StartCorrecting,
    Pause,
    Resume,
    Cancel,
}

impl ParityAction {
    /// The `ParityCheckMutations` field this action calls.
    pub fn field(self) -> &'static str {
        match self {
            Self::Start | Self::StartCorrecting => "start",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Cancel => "cancel",
        }
    }
}

/// GraphQL document and variables for `action`.
pub(crate) fn request(action: ParityAction) -> (String, Value) {
    match action {
        ParityAction::Start | ParityAction::StartCorrecting => (
            "mutation ParityStart($correct: Boolean) { parityCheck { start(correct: $correct) } }"
                .to_string(),
            json!({ "correct": action == ParityAction::StartCorrecting }),
        ),
        _ => (
            format!(
                "mutation ParityControl {{ parityCheck {{ {} }} }}",
                action.field()
            ),
            json!({}),
        ),
    }
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidParityControlArgs {
    /// Required; `Option` only because args structs must be `Default`.
    #[arg(long, value_enum)]
    #[serde(default)]
    pub action: Option<ParityAction>,
    /// Registered unraid endpoint; optional when exactly one is registered.
    #[arg(long)]
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ParityControlOutput {
    pub action: ParityAction,
    /// The mutation's JSON result as returned by Unraid.
    pub result: Value,
}

/// Control a parity check. Dry-run unless `execute: true`.
#[orca_tool(
    domain = "unraid",
    verb = "parity.control",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn unraid_parity_control(
    args: UnraidParityControlArgs,
    _ctx: &ToolCtx,
) -> Result<ParityControlOutput> {
    let action = args.action.ok_or_else(|| {
        anyhow!("`action` is required: start, start_correcting, pause, resume or cancel")
    })?;
    let (doc, vars) = request(action);
    let client = surface_client(args.endpoint, None, None, None).await?;
    let data = client.mutate_raw(&doc, vars).await?;
    Ok(ParityControlOutput {
        result: data["parityCheck"][action.field()].clone(),
        action,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [ParityAction; 5] = [
        ParityAction::Start,
        ParityAction::StartCorrecting,
        ParityAction::Pause,
        ParityAction::Resume,
        ParityAction::Cancel,
    ];

    #[test]
    fn every_action_is_a_real_parity_mutation() {
        let (_, schema) = crate::generated::SCHEMAS[0];
        let v: Value = plugin_toolkit::serde_json::from_str(schema).unwrap();
        let fields: Vec<String> = v["data"]["__schema"]["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "ParityCheckMutations")
            .unwrap()["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap().to_string())
            .collect();
        for a in ALL {
            assert!(fields.iter().any(|f| f == a.field()), "{a:?}");
            assert!(request(a).0.contains(a.field()));
        }
    }

    #[test]
    fn only_start_correcting_writes_corrections() {
        assert_eq!(request(ParityAction::Start).1, json!({ "correct": false }));
        assert_eq!(
            request(ParityAction::StartCorrecting).1,
            json!({ "correct": true })
        );
        let (doc, vars) = request(ParityAction::Pause);
        assert_eq!(doc, "mutation ParityControl { parityCheck { pause } }");
        assert_eq!(vars, json!({}));
    }

    #[test]
    fn invalid_arguments_fail_at_parse_time() {
        use plugin_toolkit::serde_json::from_value;
        let ok: UnraidParityControlArgs =
            from_value(json!({"action": "start_correcting"})).unwrap();
        assert_eq!(ok.action, Some(ParityAction::StartCorrecting));
        assert!(from_value::<UnraidParityControlArgs>(json!({"action": "stop"})).is_err());
    }
}
