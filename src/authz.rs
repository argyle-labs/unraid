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
    plugin_toolkit::authz::require_caller_admin(tool, caller)
}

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
