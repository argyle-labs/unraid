use std::path::Path;

use plugin_toolkit::contract::config::OrcaEnv;
use plugin_toolkit::instances::{InstanceConfig, PluginInstance, instances};
use plugin_toolkit::prelude::*;
use plugin_toolkit::secrets::get_required;
use plugin_toolkit::tool_manifest::minimal_ctx;

use crate::{Config, PROVIDER};

pub const LOCAL_URL: &str = "http://127.0.0.1";

const VAR_INI: &str = "/var/local/emhttp/var.ini";

#[orca::object(default)]
pub struct UnraidInstance {
    #[orca(default)]
    pub routes: Vec<Route>,
    #[orca(default)]
    pub insecure: bool,
}

impl InstanceConfig for UnraidInstance {
    const PLUGIN: &'static str = PROVIDER;
}

pub type Instance = PluginInstance<UnraidInstance>;

pub fn all() -> Result<Vec<Instance>> {
    let mut ctx = minimal_ctx(OrcaEnv::default());
    ctx.set_plugin_principal(PROVIDER);
    Ok(instances::<UnraidInstance>(&ctx)?
        .into_iter()
        .filter(|i| i.enabled)
        .collect())
}

pub fn named(name: &str) -> Result<Instance> {
    all()?
        .into_iter()
        .find(|i| i.name == name)
        .ok_or_else(|| anyhow!("no enabled unraid instance named '{name}'"))
}

fn api_key(instance: &Instance) -> Result<String> {
    let decl = instance
        .secrets
        .get("api_key")
        .ok_or_else(|| anyhow!("instance '{}' has no `api_key` secret", instance.name))?;
    Ok(get_required(&decl.path.to_string())?
        .expose_secret()
        .clone())
}

fn csrf_from_var_ini(contents: &str) -> Option<String> {
    contents.lines().find_map(|line| {
        let token = line
            .trim()
            .strip_prefix("csrf_token=")?
            .trim()
            .trim_matches('"');
        (!token.is_empty()).then(|| token.to_string())
    })
}

fn url_host(url: &str) -> Option<&str> {
    let rest = url.trim().split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match host_port.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?.0,
        None => host_port.split(':').next()?,
    };
    (!host.is_empty()).then_some(host)
}

pub(crate) fn is_loopback_url(url: &str) -> bool {
    url_host(url).is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost")
            || h.parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}

pub(crate) fn local_csrf(url: &str) -> Option<String> {
    local_csrf_from(url, Path::new(VAR_INI))
}

fn local_csrf_from(url: &str, var_ini: &Path) -> Option<String> {
    if !is_loopback_url(url) {
        return None;
    }
    std::fs::read_to_string(var_ini)
        .ok()
        .and_then(|s| csrf_from_var_ini(&s))
}

pub async fn resolve_config(instance: &Instance) -> Result<Config> {
    let api_key = api_key(instance)?;
    let cfg = &instance.config;
    let url = if cfg.routes.is_empty() {
        if !Path::new(VAR_INI).exists() {
            bail!(
                "instance '{}' has no routes and this host is not an Unraid server",
                instance.name
            );
        }
        LOCAL_URL.to_string()
    } else {
        route::resolve_reachable(&instance.name, &cfg.routes, cfg.insecure).await?
    };
    let csrf = local_csrf(&url);
    Ok(Config::new(url, api_key)
        .insecure(cfg.insecure)
        .csrf_token(csrf))
}

pub fn pick(name: Option<&str>) -> Result<Instance> {
    if let Some(name) = name {
        return named(name);
    }
    let mut all = all()?;
    match all.len() {
        1 => Ok(all.remove(0)),
        0 => bail!("no unraid instances configured"),
        n => bail!("{n} unraid instances configured; pass `endpoint` to pick one"),
    }
}

pub async fn client(name: Option<String>) -> Result<crate::Client> {
    let instance = pick(name.as_deref())?;
    Ok(crate::Client::new(resolve_config(&instance).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_token_only_attaches_to_loopback_urls() {
        let dir = tempfile::tempdir().unwrap();
        let ini = dir.path().join("var.ini");
        std::fs::write(&ini, "csrf_token=\"LOCAL-CSRF\"\n").unwrap();
        for url in [
            LOCAL_URL,
            "http://127.0.0.1:8080/",
            "https://localhost",
            "http://[::1]:80",
        ] {
            assert_eq!(
                local_csrf_from(url, &ini).as_deref(),
                Some("LOCAL-CSRF"),
                "{url}"
            );
        }
        for url in [
            "http://10.0.0.5",
            "https://tower.example:443",
            "http://127.0.0.1.example",
            "http://localhost@10.0.0.5",
            "http://10.0.0.5/127.0.0.1",
        ] {
            assert_eq!(local_csrf_from(url, &ini), None, "{url}");
        }
    }

    #[test]
    fn csrf_token_parsed_from_var_ini() {
        let ini = "NAME=\"tower\"\ncsrf_token=\"ABC123\"\nversion=\"7.3.1\"\n";
        assert_eq!(csrf_from_var_ini(ini).as_deref(), Some("ABC123"));
        assert_eq!(csrf_from_var_ini("csrf_token=\"\"\n"), None);
        assert_eq!(csrf_from_var_ini("NAME=\"tower\"\n"), None);
    }
}
