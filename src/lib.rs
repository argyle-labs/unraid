#[allow(non_camel_case_types, unused_imports, dead_code, clippy::all)]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/modules.rs"));
}

pub mod authz;
pub mod backup;
pub mod checks;
pub mod cifs_mounts;
pub mod deploy;
pub mod disk_health;
pub mod docker_adopt;
pub mod dstate;
pub mod exports;
pub mod host_settings;
pub mod host_settings_write;
pub mod instance;
pub mod labels;
pub mod libvirt_stack;
pub mod mover;
pub mod nfs_hygiene;
pub mod parity;
pub mod parity_control;
pub mod permissions;
pub mod procfs;
pub mod registration;
pub mod schema_pull;
pub mod share_cache;
pub mod share_placement;
pub mod smb_share_write;
pub mod smb_shares;
#[cfg(test)]
pub(crate) mod test_support;
pub mod topology;
pub mod unit_provider;
pub mod ups;
pub mod version;
pub mod vm_autostart;
pub mod vm_availability;
pub mod vm_inventory;
pub mod vm_manager;
pub mod vm_power;
pub mod vm_xml;
pub mod zfs_health;

pub const PROVIDER: &str = "unraid";

use crate::generated::v7_3_1::{
    AddPlugin, ArrayStatus, ConfigureUps, CpuFlags, DockerContainers, InstalledPlugins,
    ParityHistory, RemovePlugin, Shares, UpsConfiguration, UpsDevices, VarsVersion, Vms,
    add_plugin, array_status, configure_ups, cpu_flags, docker_containers, installed_plugins,
    parity_history, remove_plugin, shares, ups_configuration, ups_devices, vars_version, vms,
};
use plugin_toolkit::graphql::{Client as GraphQlClient, GraphQLQuery, GraphQlErrors};
use plugin_toolkit::scrub::REDACTED;
use plugin_toolkit::tracing;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use crate::version::UnraidVersion;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiVersion {
    V7_3_1,
}

impl ApiVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            ApiVersion::V7_3_1 => "7.3.1",
        }
    }

    pub fn from_probed(v: &UnraidVersion) -> Option<Self> {
        match v.module? {
            "v7_3_1" => Some(ApiVersion::V7_3_1),
            _ => None,
        }
    }

    pub fn newest() -> Self {
        ApiVersion::V7_3_1
    }
}

#[derive(Clone)]
pub struct Config {
    pub url: String,
    pub api_key: String,
    pub csrf_token: Option<String>,
    pub insecure: bool,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("url", &self.url)
            .field("api_key", &REDACTED)
            .field("csrf_token", &self.csrf_token.as_ref().map(|_| REDACTED))
            .field("insecure", &self.insecure)
            .finish()
    }
}

impl Config {
    pub fn new(url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            api_key: api_key.into(),
            csrf_token: None,
            insecure: false,
        }
    }

    pub fn insecure(mut self, on: bool) -> Self {
        self.insecure = on;
        self
    }

    pub fn csrf_token(mut self, token: Option<String>) -> Self {
        self.csrf_token = token;
        self
    }

    fn endpoint(&self) -> String {
        format!("{}/graphql", self.url.trim().trim_end_matches('/'))
    }

    pub(crate) fn headers(&self) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("x-api-key".to_string(), self.api_key.clone());
        if let Some(token) = &self.csrf_token {
            headers.insert("x-csrf-token".to_string(), token.clone());
        }
        headers
    }
}

#[derive(Debug)]
pub enum UnraidError {
    GraphQl(GraphQlErrors),
}

impl std::fmt::Display for UnraidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnraidError::GraphQl(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for UnraidError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UnraidError::GraphQl(e) => Some(e),
        }
    }
}

impl From<GraphQlErrors> for UnraidError {
    fn from(e: GraphQlErrors) -> Self {
        UnraidError::GraphQl(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriftStatus {
    Match,
    Drifted {
        version: String,
        embedded_sha: String,
        live_sha: String,
    },
    Unsupported {
        version: String,
        live_sha: String,
    },
    ProbeReturnedNull,
    ProbeFailed,
}

fn warned_keys() -> &'static Mutex<HashSet<String>> {
    static SET: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(HashSet::new()))
}

#[derive(Clone)]
pub struct Client {
    endpoint: String,
    headers: HashMap<String, String>,
    insecure: bool,
    api: ApiVersion,
    gql: GraphQlClient,
}

impl Client {
    pub fn new(cfg: Config) -> Self {
        Self::new_with(cfg, ApiVersion::newest())
    }

    pub fn new_with(cfg: Config, api: ApiVersion) -> Self {
        Self {
            endpoint: cfg.endpoint(),
            headers: cfg.headers(),
            insecure: cfg.insecure,
            api,
            gql: GraphQlClient::new(),
        }
    }

    pub async fn new_probed(cfg: Config) -> Result<Self, UnraidError> {
        let probe = Self::new(cfg.clone());
        let raw = probe.probe_version().await?.unwrap_or_default();
        let v = UnraidVersion::parse(&raw);
        let api = ApiVersion::from_probed(&v).unwrap_or_else(ApiVersion::newest);
        Ok(Self::new_with(cfg, api))
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn api_version(&self) -> ApiVersion {
        self.api
    }

    pub async fn installed_plugins(&self) -> Result<installed_plugins::ResponseData, UnraidError> {
        self.run::<InstalledPlugins>(installed_plugins::Variables)
            .await
    }

    pub async fn array(&self) -> Result<array_status::ResponseData, UnraidError> {
        self.run::<ArrayStatus>(array_status::Variables).await
    }

    pub async fn shares(&self) -> Result<shares::ResponseData, UnraidError> {
        self.run::<Shares>(shares::Variables).await
    }

    pub async fn docker_containers(&self) -> Result<docker_containers::ResponseData, UnraidError> {
        self.run::<DockerContainers>(docker_containers::Variables)
            .await
    }

    pub async fn ups_devices(&self) -> Result<ups_devices::ResponseData, UnraidError> {
        self.run::<UpsDevices>(ups_devices::Variables).await
    }

    pub async fn ups_configuration(&self) -> Result<ups_configuration::ResponseData, UnraidError> {
        self.run::<UpsConfiguration>(ups_configuration::Variables)
            .await
    }

    pub async fn configure_ups(
        &self,
        config: configure_ups::UPSConfigInput,
    ) -> Result<configure_ups::ResponseData, UnraidError> {
        self.run::<ConfigureUps>(configure_ups::Variables { config })
            .await
    }

    pub async fn parity_history(&self) -> Result<parity_history::ResponseData, UnraidError> {
        self.run::<ParityHistory>(parity_history::Variables).await
    }

    pub async fn vms(&self) -> Result<vms::ResponseData, UnraidError> {
        self.run::<Vms>(vms::Variables).await
    }

    pub async fn cpu_flags(&self) -> Result<Option<Vec<String>>, UnraidError> {
        let data = self.run::<CpuFlags>(cpu_flags::Variables).await?;
        Ok(data.info.cpu.flags)
    }

    pub async fn add_plugin(
        &self,
        input: add_plugin::PluginManagementInput,
    ) -> Result<add_plugin::ResponseData, UnraidError> {
        self.run::<AddPlugin>(add_plugin::Variables { input }).await
    }

    pub async fn probe_version(&self) -> Result<Option<String>, UnraidError> {
        let data = self.run::<VarsVersion>(vars_version::Variables).await?;
        Ok(data.vars.version)
    }

    pub async fn warn_on_drift(&self) -> Result<DriftStatus, UnraidError> {
        let version = match self.probe_version().await? {
            Some(v) => v,
            None => return Ok(DriftStatus::ProbeReturnedNull),
        };
        let embedded = schema_pull::embedded_for(&version);
        let live_raw =
            match schema_pull::introspect_raw(&self.endpoint, &self.headers, self.insecure).await {
                Ok(s) => s,
                Err(_) => return Ok(DriftStatus::ProbeFailed),
            };
        let live_sha = schema_pull::sha256_hex(live_raw.as_bytes());
        let status = match embedded {
            None => DriftStatus::Unsupported {
                version: version.clone(),
                live_sha: live_sha.clone(),
            },
            Some(e) if schema_pull::sha256_hex(e.as_bytes()) == live_sha => DriftStatus::Match,
            Some(e) => DriftStatus::Drifted {
                version: version.clone(),
                embedded_sha: schema_pull::sha256_hex(e.as_bytes()),
                live_sha: live_sha.clone(),
            },
        };
        let key = format!("{}|{}|{}", self.endpoint, version, live_sha);
        let mut set = warned_keys().lock().expect("warned_keys poisoned");
        const MAX_WARNED_KEYS: usize = 256;
        if set.len() >= MAX_WARNED_KEYS {
            set.clear();
        }
        if matches!(
            status,
            DriftStatus::Drifted { .. } | DriftStatus::Unsupported { .. }
        ) && set.insert(key)
        {
            drop(set);
            match &status {
                DriftStatus::Drifted { embedded_sha, .. } => tracing::warn!(
                    endpoint = %self.endpoint,
                    version = %version,
                    embedded_sha256 = %embedded_sha,
                    live_sha256 = %live_sha,
                    "unraid schema drift: live introspection differs from committed schema; queries may break",
                ),
                DriftStatus::Unsupported { .. } => tracing::warn!(
                    endpoint = %self.endpoint,
                    version = %version,
                    live_sha256 = %live_sha,
                    "unraid version has no committed schema",
                ),
                _ => {}
            }
        }
        Ok(status)
    }

    pub async fn remove_plugin(
        &self,
        input: remove_plugin::PluginManagementInput,
    ) -> Result<remove_plugin::ResponseData, UnraidError> {
        self.run::<RemovePlugin>(remove_plugin::Variables { input })
            .await
    }

    pub async fn query<Q>(&self, variables: Q::Variables) -> Result<Q::ResponseData, UnraidError>
    where
        Q: GraphQLQuery,
    {
        self.run::<Q>(variables).await
    }

    pub async fn mutate_raw(
        &self,
        document: &str,
        variables: plugin_toolkit::serde_json::Value,
    ) -> Result<plugin_toolkit::serde_json::Value, UnraidError> {
        self.raw(document, variables).await
    }

    pub async fn query_raw(
        &self,
        document: &str,
        variables: plugin_toolkit::serde_json::Value,
    ) -> Result<plugin_toolkit::serde_json::Value, UnraidError> {
        self.raw(document, variables).await
    }

    async fn raw(
        &self,
        document: &str,
        variables: plugin_toolkit::serde_json::Value,
    ) -> Result<plugin_toolkit::serde_json::Value, UnraidError> {
        let mut req = plugin_toolkit::graphql::QueryRequest::new(&self.endpoint, document)
            .variables(variables)
            .headers(&self.headers);
        req.insecure = self.insecure;
        let resp = self.gql.query(req).await?;
        Ok(resp.data)
    }

    async fn run<Q>(&self, variables: Q::Variables) -> Result<Q::ResponseData, UnraidError>
    where
        Q: GraphQLQuery,
    {
        Ok(self
            .gql
            .query_typed::<Q>(
                &self.endpoint,
                variables,
                Some(&self.headers),
                self.insecure,
            )
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::prelude::json;
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn cfg(uri: String) -> Config {
        Config::new(uri, "tok")
    }

    #[test]
    fn config_debug_redacts_secrets() {
        let c = Config::new("http://10.0.0.5", "secret-key").csrf_token(Some("secret-csrf".into()));
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("secret-key"), "{dbg}");
        assert!(!dbg.contains("secret-csrf"), "{dbg}");
        assert!(dbg.contains("http://10.0.0.5"), "{dbg}");
    }

    #[tokio::test]
    async fn installed_plugins_sends_api_key_and_parses_scalar() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .and(header("x-api-key", "tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "installedUnraidPlugins": ["foo", "bar"] }
            })))
            .mount(&server)
            .await;
        let r = Client::new(cfg(server.uri()))
            .installed_plugins()
            .await
            .unwrap();
        assert_eq!(r.installed_unraid_plugins, vec!["foo", "bar"]);
    }

    #[tokio::test]
    async fn add_plugin_serializes_input() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .and(body_partial_json(
                json!({"variables": {"input": {"names": ["ca.cleanup.appdata.plg"]}}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "addPlugin": true }
            })))
            .mount(&server)
            .await;
        let out = Client::new(cfg(server.uri()))
            .add_plugin(add_plugin::PluginManagementInput {
                names: vec!["ca.cleanup.appdata.plg".into()],
                bundled: false,
                restart: false,
            })
            .await
            .unwrap();
        assert!(out.add_plugin);
    }

    #[tokio::test]
    async fn graphql_errors_propagate() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": null,
                "errors": [{"message": "array offline"}]
            })))
            .mount(&server)
            .await;
        let err = Client::new(cfg(server.uri())).array().await.unwrap_err();
        assert!(matches!(err, UnraidError::GraphQl(_)));
    }

    #[tokio::test]
    async fn probe_version_returns_string() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "vars": { "version": "7.3.1" } }
            })))
            .mount(&server)
            .await;
        let v = Client::new(cfg(server.uri()))
            .probe_version()
            .await
            .unwrap();
        assert_eq!(v.as_deref(), Some("7.3.1"));
    }

    #[tokio::test]
    async fn new_probed_selects_api_version_from_live_probe() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "vars": { "version": "7.3.1-rc4" } }
            })))
            .mount(&server)
            .await;
        let c = Client::new_probed(cfg(server.uri())).await.unwrap();
        assert_eq!(c.api_version(), ApiVersion::V7_3_1);
    }

    #[tokio::test]
    async fn new_probed_falls_back_to_newest_when_unknown_version() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "vars": { "version": "9.9.9" } }
            })))
            .mount(&server)
            .await;
        let c = Client::new_probed(cfg(server.uri())).await.unwrap();
        assert_eq!(c.api_version(), ApiVersion::newest());
    }

    #[test]
    fn api_version_round_trips_through_parsed_version() {
        let v = UnraidVersion::parse("7.3.1");
        assert_eq!(ApiVersion::from_probed(&v), Some(ApiVersion::V7_3_1));
        assert_eq!(ApiVersion::V7_3_1.as_str(), "7.3.1");
    }

    #[tokio::test]
    async fn warn_on_drift_flags_mismatch() {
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
        let status = Client::new(cfg(server.uri()))
            .warn_on_drift()
            .await
            .unwrap();
        assert!(matches!(status, DriftStatus::Drifted { .. }));
    }

    #[tokio::test]
    async fn warn_on_drift_unsupported_for_unknown_version() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "vars": { "version": "9.9.9" } }
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        let status = Client::new(cfg(server.uri()))
            .warn_on_drift()
            .await
            .unwrap();
        assert!(matches!(status, DriftStatus::Unsupported { .. }));
    }

    #[test]
    fn endpoint_trims_trailing_slash() {
        let c = Config::new("http://srv/", "tok").insecure(true);
        assert_eq!(c.endpoint(), "http://srv/graphql");
        assert!(c.insecure);
    }

    #[tokio::test]
    async fn csrf_token_is_sent_when_set() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .and(header("x-api-key", "tok"))
            .and(header("x-csrf-token", "csrf"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "vars": { "version": "7.3.1" } }
            })))
            .mount(&server)
            .await;
        let v = Client::new(cfg(server.uri()).csrf_token(Some("csrf".into())))
            .probe_version()
            .await
            .unwrap();
        assert_eq!(v.as_deref(), Some("7.3.1"));
    }

    #[test]
    fn headers_omit_csrf_when_unset() {
        let h = cfg("http://10.0.0.10".into()).headers();
        assert_eq!(h.get("x-api-key").map(String::as_str), Some("tok"));
        assert!(!h.contains_key("x-csrf-token"));
    }
}
