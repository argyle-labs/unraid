//! `unraid.parity.control` — start, pause, resume or cancel a parity check
//! through the Unraid GraphQL `parityCheck { ... }` mutations.
//!
//! Pausing is the immediate relief when a check starves share I/O (see the
//! `parity-io-starvation` finding). Execute-gated: dry-run by default.
//! `start` defaults to a read-only check (`correct: false`); writing parity
//! corrections must be asked for explicitly.

use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{Value, json};

use crate::tools::surface_client;

const ACTIONS: &[&str] = &["start", "pause", "resume", "cancel"];

/// GraphQL document and variables for `action`.
pub(crate) fn request(action: &str, correct: bool) -> Result<(String, Value)> {
    match action {
        "start" => Ok((
            "mutation ParityStart($correct: Boolean) { parityCheck { start(correct: $correct) } }"
                .to_string(),
            json!({ "correct": correct }),
        )),
        "pause" | "resume" | "cancel" => Ok((
            format!("mutation ParityControl {{ parityCheck {{ {action} }} }}"),
            json!({}),
        )),
        _ => bail!(
            "unknown action '{action}'; expected one of {}",
            ACTIONS.join(", ")
        ),
    }
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct UnraidParityControlArgs {
    /// start | pause | resume | cancel.
    #[arg(long)]
    pub action: String,
    /// With `start`: write corrections to parity. Default false (check only).
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub correct: bool,
    /// Registered unraid endpoint; optional when exactly one is registered.
    #[arg(long)]
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[orca_struct]
#[derive(Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ParityControlOutput {
    pub action: String,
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
    if args.correct && args.action != "start" {
        bail!("`correct` only applies to `start`");
    }
    let (doc, vars) = request(&args.action, args.correct)?;
    let client = surface_client(args.endpoint, None, None, None).await?;
    let data = client.mutate_raw(&doc, vars).await?;
    Ok(ParityControlOutput {
        result: data["parityCheck"][&args.action].clone(),
        action: args.action,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        for a in ACTIONS {
            assert!(fields.iter().any(|f| f == a), "{a}");
            assert!(request(a, false).unwrap().0.contains(a));
        }
    }

    #[test]
    fn start_is_check_only_unless_correct() {
        let (doc, vars) = request("start", false).unwrap();
        assert!(doc.contains("start(correct: $correct)"));
        assert_eq!(vars, json!({ "correct": false }));
        assert_eq!(
            request("start", true).unwrap().1,
            json!({ "correct": true })
        );
    }

    #[test]
    fn pause_has_no_variables_and_unknown_is_refused() {
        let (doc, vars) = request("pause", false).unwrap();
        assert_eq!(doc, "mutation ParityControl { parityCheck { pause } }");
        assert_eq!(vars, json!({}));
        assert!(request("stop", false).is_err());
    }
}
