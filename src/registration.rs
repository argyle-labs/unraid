use plugin_toolkit::abi::BackendDef;
use plugin_toolkit::anyhow::Result;
use plugin_toolkit::backend_def::backup_kind_backend_def;
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::diagnostics::{
    DiagnoseArgs, DiagnosticsProvider, Finding, FindingKind,
};
use plugin_toolkit::contract::ups::{
    UpsConfig, UpsConfigOutcome, UpsProvider, UpsQueryArgs, UpsState,
};
use plugin_toolkit::serde_json::Value;

const BACKUP_PREFIX: &str = "unraid.__backup";
const BACKUP_KIND: &str = "unraid-config";

pub struct UnraidDiagnostics;

impl DiagnosticsProvider for UnraidDiagnostics {
    fn name(&self) -> &str {
        crate::PROVIDER
    }

    fn diagnose(&self, args: DiagnoseArgs) -> BoxFuture<'_, Result<Vec<Finding>>> {
        Box::pin(async move { Ok(crate::checks::diagnose_typed(args).await) })
    }

    fn kinds(&self) -> Vec<FindingKind> {
        crate::checks::KINDS.iter().map(|k| (*k).into()).collect()
    }
}

pub struct UnraidUps;

impl UpsProvider for UnraidUps {
    fn name(&self) -> &str {
        crate::PROVIDER
    }

    fn state(&self, args: UpsQueryArgs) -> BoxFuture<'_, Result<Vec<UpsState>>> {
        Box::pin(async move {
            crate::ups::state_typed(args)
                .await
                .map_err(|e| plugin_toolkit::anyhow::anyhow!(e))
        })
    }

    fn config_get(&self, args: UpsQueryArgs) -> BoxFuture<'_, Result<Vec<UpsConfig>>> {
        Box::pin(async move {
            crate::ups::config_get_typed(args)
                .await
                .map_err(|e| plugin_toolkit::anyhow::anyhow!(e))
        })
    }

    fn config_set(&self, config: UpsConfig) -> BoxFuture<'_, Result<UpsConfigOutcome>> {
        Box::pin(async move {
            crate::ups::config_set_typed(config)
                .await
                .map_err(|e| plugin_toolkit::anyhow::anyhow!(e))
        })
    }
}

pub fn backup_backend_def() -> BackendDef {
    backup_kind_backend_def(BACKUP_KIND, BACKUP_PREFIX)
}

pub fn backup_dispatcher(tool: &str, args: Value) -> Option<std::result::Result<Value, Value>> {
    let op = tool
        .strip_prefix(BACKUP_PREFIX)
        .and_then(|s| s.strip_prefix('.'))?;
    let args_json = args.to_string();
    Some(
        crate::backup::dispatch(op, &args_json)
            .map(|s| plugin_toolkit::serde_json::from_str(&s).unwrap_or(Value::String(s)))
            .map_err(Value::String),
    )
}
