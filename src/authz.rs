//! Caller authorization for verbs that run their own dry run.
//!
//! A verb that needs admin to execute also needs admin to dry-run: the plan
//! itself discloses host state and probes privileged paths. Such verbs set
//! `execute_gated = false`, so the central gate does not check for them, and
//! call [`require_admin`] before any planning.

use plugin_toolkit::contract::CallerIdentity;
use plugin_toolkit::prelude::*;

/// Fail closed: only an identified admin-tier caller passes.
pub fn require_admin(tool: &str, caller: Option<&CallerIdentity>) -> Result<()> {
    plugin_toolkit::authz::require_caller_admin(&format!("{tool}:"), caller)
}

/// A `ToolCtx` carrying a caller with `role`, or none, for verb tests.
#[cfg(test)]
pub(crate) fn test_ctx(role: Option<&str>) -> ToolCtx {
    use plugin_toolkit::contract::config::{Config, Model};
    use std::sync::Arc;
    let mut ctx = ToolCtx::new(Arc::new(Config {
        anthropic_api_key: None,
        lmstudio_url: String::new(),
        ollama_url: String::new(),
        default_model: Model::LMStudio {
            id: String::new(),
            url: String::new(),
        },
        app_dir: std::path::PathBuf::from("/tmp"),
        memory_root: std::path::PathBuf::from("/tmp"),
        db_path: std::path::PathBuf::from("/tmp/orca-unraid-authz-test.db"),
        ports: Default::default(),
    }));
    ctx.set_caller(role.map(|r| CallerIdentity {
        user_id: "1".into(),
        username: "u".into(),
        role: r.into(),
        can_mutate: true,
    }));
    ctx
}
