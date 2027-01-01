use plugin_toolkit::contract::ups::{UpsConfig, UpsConfigOutcome, UpsQueryArgs, UpsState};

use crate::generated::v7_3_1::configure_ups::{UPSConfigInput, UPSKillPower};
use crate::instance::{self, resolve_config};
use crate::{Client, PROVIDER};

async fn first_client() -> Result<Option<Client>, String> {
    let Some(row) = instance::all()
        .ok()
        .and_then(|rows| rows.into_iter().find(|e| e.enabled))
    else {
        return Ok(None);
    };
    let cfg = resolve_config(&row).await.map_err(|e| format!("{e:#}"))?;
    Ok(Some(Client::new(cfg)))
}

pub async fn state_typed(args: UpsQueryArgs) -> Result<Vec<UpsState>, String> {
    let Some(client) = first_client().await? else {
        return Ok(Vec::new());
    };
    let states: Vec<UpsState> = client
        .ups_devices()
        .await
        .map_err(|e| format!("upsDevices query failed: {e}"))?
        .ups_devices
        .into_iter()
        .map(|d| {
            let status = d.status;
            let low_battery = status.split_whitespace().any(|f| f == "LB");
            let on_battery = status.split_whitespace().any(|f| f == "OB");
            UpsState {
                provider: PROVIDER.to_string(),
                id: if d.id.is_empty() {
                    d.name.clone()
                } else {
                    d.id
                },
                model: (!d.model.is_empty()).then_some(d.model),
                battery_charge: Some(d.battery.charge_level as f64),
                battery_runtime_ms: Some(d.battery.estimated_runtime * 1000),
                input_voltage: Some(d.power.input_voltage),
                load_percent: Some(d.power.load_percentage as f64),
                on_battery,
                low_battery,
                status,
            }
        })
        .filter(|s| args.id.as_ref().is_none_or(|id| &s.id == id))
        .collect();
    Ok(states)
}

pub async fn config_get_typed(args: UpsQueryArgs) -> Result<Vec<UpsConfig>, String> {
    let Some(client) = first_client().await? else {
        return Ok(Vec::new());
    };
    let c = client
        .ups_configuration()
        .await
        .map_err(|e| format!("upsConfiguration query failed: {e}"))?
        .ups_configuration;
    let cfg = UpsConfig {
        id: args
            .id
            .or(c.ups_name)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string()),
        battery_level: c.battery_level,
        low_runtime_ms: c.minutes.map(|m| m * 60_000),
        on_battery_timeout_ms: c.timeout.map(|s| s * 1000),
        kill_power: c.kill_ups.map(|k| k.eq_ignore_ascii_case("yes")),
        shutdown_cmd: None,
    };
    Ok(vec![cfg])
}

pub async fn config_set_typed(cfg: UpsConfig) -> Result<UpsConfigOutcome, String> {
    let Some(client) = first_client().await? else {
        return Err("no Unraid endpoint registered (not on the peer?)".to_string());
    };
    let input = UPSConfigInput {
        service: None,
        ups_cable: None,
        custom_ups_cable: None,
        ups_type: None,
        device: None,
        override_ups_capacity: None,
        battery_level: cfg.battery_level,
        minutes: cfg.low_runtime_ms.map(|ms| ms / 60_000),
        timeout: cfg.on_battery_timeout_ms.map(|ms| ms / 1000),
        kill_ups: cfg.kill_power.map(|k| {
            if k {
                UPSKillPower::YES
            } else {
                UPSKillPower::NO
            }
        }),
    };
    let ok = client
        .configure_ups(input)
        .await
        .map_err(|e| format!("configureUps mutation failed: {e}"))?
        .configure_ups;
    Ok(UpsConfigOutcome {
        id: cfg.id,
        provider: PROVIDER.to_string(),
        ok,
        message: if ok {
            "applied UPS config via configureUps".to_string()
        } else {
            "configureUps returned false".to_string()
        },
        restart_required: false,
    })
}
