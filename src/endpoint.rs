//! Unraid endpoint registry.
//!
//! Endpoints are typed config reconciled by orca; `#[endpoint_resource]` owns
//! their table and generates no tools. The shared `endpoints` table persists
//! only `routes`/`enabled`/`insecure`, so the API key lives in the secrets
//! domain under `unraid.<endpoint>.api_key`.
//!
//! Addressing is the endpoint's `routes`, tried in order by
//! [`route::resolve_reachable`]. An endpoint with no routes at all, on a host
//! that is itself Unraid, is colocated: the daemon reaches the API through
//! nginx on loopback, which proxies the root-owned unix socket — see
//! [[project-unraid-graphql-unix-socket-endpoint]].

use std::path::Path;

use plugin_toolkit::prelude::*;
use plugin_toolkit::secrets;

use crate::{Config, PROVIDER};

/// GraphQL front of the host this daemon runs on.
pub const LOCAL_URL: &str = "http://127.0.0.1";

/// emhttp's state file; carries the host's current `csrf_token`.
const VAR_INI: &str = "/var/local/emhttp/var.ini";

#[endpoint_resource(plugin = "unraid", skip = "list,detail,create,update,delete")]
pub struct UnraidEndpoint {
    /// Accept self-signed TLS certs on https routes.
    pub insecure: bool,
}

fn api_key_secret(name: &str) -> Result<secrets::SecretRef> {
    secrets::scoped_name(PROVIDER, name, "api_key")
}

fn api_key(name: &str) -> Result<String> {
    secrets::get(api_key_secret(name)?.as_str())?
        .map(|k| k.expose_secret().clone())
        .filter(|k| !k.is_empty())
        .ok_or_else(|| anyhow!("no api_key configured for endpoint '{name}'"))
}

/// `csrf_token` from emhttp's `var.ini` contents (`csrf_token="…"`).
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

/// Host of `scheme://[userinfo@]host[:port][/…]`, brackets stripped from IPv6.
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

/// This host's emhttp CSRF token, only for a loopback `url`: the token is a
/// local browser-session credential and must never leave the box.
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

/// Resolve a registered endpoint into a ready [`Config`]: the first reachable
/// route (loopback only when no route is registered and this host is Unraid),
/// the API key from the secrets domain, and this host's CSRF token when the
/// resolved URL is loopback.
pub async fn resolve_config(row: &EndpointRow) -> Result<Config> {
    resolve_config_with(row, Path::new(VAR_INI)).await
}

async fn resolve_config_with(row: &EndpointRow, var_ini: &Path) -> Result<Config> {
    let api_key = api_key(&row.name)?;
    // Registered-but-unusable routes must error rather than fall back to
    // loopback, or a remote endpoint's key would be sent to this host.
    let url = if row.routes.is_empty() {
        if !var_ini.exists() {
            bail!(
                "endpoint '{}' has no routes and this host is not an Unraid server; \
                 give it a route in its endpoint config",
                row.name
            );
        }
        LOCAL_URL.to_string()
    } else {
        route::resolve_reachable(&row.name, &row.routes, row.insecure).await?
    };
    let csrf = local_csrf_from(&url, var_ini);
    Ok(Config::new(url, api_key)
        .insecure(row.insecure)
        .csrf_token(csrf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Client;
    use crate::test_support::{Store, rt, seed, with_store};
    use plugin_toolkit::abi::DbValue;
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::rc::Rc;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A `var.ini` marking this host as Unraid, carrying `token` as its CSRF.
    fn var_ini(token: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("var.ini");
        std::fs::write(&path, format!("csrf_token=\"{token}\"\n")).unwrap();
        (dir, path)
    }

    #[test]
    fn stored_api_key_reaches_the_client_headers_via_routes() {
        let rt = rt();
        let server = rt.block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/graphql"))
                .and(header("x-api-key", "k-stored"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "data": { "vars": { "version": "7.3.1" } }
                })))
                .expect(1)
                .mount(&server)
                .await;
            server
        });
        let store = Rc::new(RefCell::new(Store::default()));
        let route = route::parse_route(&format!("lan_v4={}", server.uri())).unwrap();

        let cfg = with_store(&store, || {
            rt.block_on(async {
                seed("tower-a", "k-stored", vec![route]);
                let row = endpoint_db::require("tower-a").unwrap();
                resolve_config(&row).await.unwrap()
            })
        });

        let s = store.borrow();
        assert_eq!(
            s.secrets.get("unraid.tower-a.api_key").map(String::as_str),
            Some("k-stored")
        );
        assert!(
            s.rows
                .iter()
                .all(|r| !r.values().any(|v| *v == DbValue::Text("k-stored".into()))),
            "api_key must never land in the endpoint row"
        );
        assert_eq!(cfg.url, server.uri());

        let version = rt
            .block_on(Client::new(cfg).probe_version())
            .expect("request carried the stored x-api-key");
        assert_eq!(version.as_deref(), Some("7.3.1"));
    }

    #[test]
    fn no_routes_on_an_unraid_host_resolves_to_loopback_with_csrf() {
        let rt = rt();
        let store = Rc::new(RefCell::new(Store::default()));
        let (_dir, ini) = var_ini("LOCAL-CSRF");
        let cfg = with_store(&store, || {
            rt.block_on(async {
                seed("tower-c", "k", Vec::new());
                let row = endpoint_db::require("tower-c").unwrap();
                resolve_config_with(&row, &ini).await.unwrap()
            })
        });
        assert_eq!(cfg.url, LOCAL_URL);
        assert_eq!(
            cfg.headers().get("x-csrf-token").map(String::as_str),
            Some("LOCAL-CSRF")
        );
    }

    #[test]
    fn no_routes_off_an_unraid_host_errors() {
        let rt = rt();
        let store = Rc::new(RefCell::new(Store::default()));
        let dir = tempfile::tempdir().unwrap();
        let err = with_store(&store, || {
            rt.block_on(async {
                seed("tower-g", "k", Vec::new());
                let row = endpoint_db::require("tower-g").unwrap();
                resolve_config_with(&row, &dir.path().join("var.ini"))
                    .await
                    .unwrap_err()
            })
        });
        assert!(
            err.to_string()
                .contains("this host is not an Unraid server"),
            "{err}"
        );
    }

    #[test]
    fn only_route_disabled_errors_instead_of_falling_back_to_loopback() {
        let rt = rt();
        let store = Rc::new(RefCell::new(Store::default()));
        let (_dir, ini) = var_ini("LOCAL-CSRF");
        let mut route = route::parse_route("lan_v4=http://10.0.0.5").unwrap();
        route.enabled = false;
        let err = with_store(&store, || {
            rt.block_on(async {
                seed("tower-h", "k", vec![route]);
                let row = endpoint_db::require("tower-h").unwrap();
                resolve_config_with(&row, &ini).await.unwrap_err()
            })
        });
        assert!(
            err.to_string()
                .contains("no enabled URL-addressable routes"),
            "{err}"
        );
    }

    #[test]
    fn csrf_token_only_attaches_to_loopback_urls() {
        let (_dir, ini) = var_ini("LOCAL-CSRF");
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
    fn missing_api_key_names_the_endpoint() {
        let rt = rt();
        let store = Rc::new(RefCell::new(Store::default()));
        let err = with_store(&store, || {
            let row = EndpointRow {
                name: "tower-d".into(),
                insecure: false,
                routes: Routes::default(),
                enabled: true,
            };
            endpoint_db::insert(&row).unwrap();
            rt.block_on(resolve_config(&row)).unwrap_err()
        });
        assert!(
            err.to_string()
                .contains("no api_key configured for endpoint 'tower-d'"),
            "{err}"
        );
    }

    #[test]
    fn csrf_token_parsed_from_var_ini() {
        let ini = "NAME=\"tower\"\ncsrf_token=\"ABC123\"\nversion=\"7.3.1\"\n";
        assert_eq!(csrf_from_var_ini(ini).as_deref(), Some("ABC123"));
        assert_eq!(csrf_from_var_ini("csrf_token=\"\"\n"), None);
        assert_eq!(csrf_from_var_ini("NAME=\"tower\"\n"), None);
    }
}
