use crate::{Client, Config};
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{self, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct DriftReport {
    pub probed_version: String,
    pub embedded_sha256: Option<String>,
    pub live_sha256: String,
    pub identical: bool,
}

pub async fn check_drift(cfg: Config) -> Result<DriftReport> {
    bounded(
        &cfg.endpoint(),
        PULL_TIMEOUT,
        check_drift_inner(cfg.clone()),
    )
    .await
}

async fn check_drift_inner(cfg: Config) -> Result<DriftReport> {
    let client = Client::new(cfg.clone());
    let probed_version = client
        .probe_version()
        .await?
        .ok_or_else(|| anyhow!("unraid server returned null version"))?;
    let live = run_introspection(&cfg).await?;
    let live_sha256 = sha256_hex(live.as_bytes());
    let embedded_sha256 = embedded_for(&probed_version).map(|s| sha256_hex(s.as_bytes()));
    let identical =
        embedded_for(&probed_version).is_some_and(|embedded| same_schema(embedded, &live));
    Ok(DriftReport {
        probed_version,
        embedded_sha256,
        live_sha256,
        identical,
    })
}

pub fn embedded_for(probed: &str) -> Option<&'static str> {
    let trimmed = probed
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()
        .unwrap_or(probed);
    crate::generated::SCHEMAS
        .iter()
        .find(|(v, _)| *v == trimmed)
        .map(|(_, s)| *s)
}

fn same_schema(a: &str, b: &str) -> bool {
    let schema = |raw: &str| {
        serde_json::from_str::<Value>(raw)
            .ok()
            .and_then(|v| v.pointer("/data/__schema").cloned())
    };
    schema(a).is_some_and(|a| Some(a) == schema(b))
}

pub(crate) const INTROSPECTION_QUERY: &str = include_str!("../scripts/introspection.graphql");

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    plugin_toolkit::hash::sha256_hex(bytes)
}

#[derive(Debug)]
pub struct SchemaPull {
    pub version: String,
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
}

pub async fn schema_pull(cfg: Config, dir: &Path) -> Result<SchemaPull> {
    bounded(
        &cfg.endpoint(),
        PULL_TIMEOUT,
        schema_pull_inner(cfg.clone(), dir),
    )
    .await
}

const PULL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);
const INTROSPECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

async fn bounded<T>(
    endpoint: &str,
    limit: std::time::Duration,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(limit, work).await.map_err(|_| {
        anyhow!(
            "unraid schema pull from {} timed out after {}s; check the host is reachable \
                 and the API key is valid",
            endpoint,
            limit.as_secs()
        )
    })?
}

async fn schema_pull_inner(cfg: Config, dir: &Path) -> Result<SchemaPull> {
    let client = Client::new(cfg.clone());

    let version = client
        .probe_version()
        .await?
        .ok_or_else(|| anyhow!("unraid server returned null version — auth ok but vars empty"))?;

    let introspection_json = run_introspection(&cfg).await?;

    std::fs::create_dir_all(dir)
        .with_context(|| format!("create schemas dir {}", dir.display()))?;
    let path = dir.join(format!("{version}.introspection.json"));
    std::fs::write(&path, introspection_json.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;

    let sha256 = sha256_hex(introspection_json.as_bytes());

    Ok(SchemaPull {
        version,
        path,
        sha256,
        bytes: introspection_json.len() as u64,
    })
}

async fn run_introspection(cfg: &Config) -> Result<String> {
    introspect_raw(&cfg.endpoint(), &cfg.headers(), cfg.insecure).await
}

pub async fn introspect_raw(
    endpoint: &str,
    headers: &std::collections::HashMap<String, String>,
    insecure: bool,
) -> Result<String> {
    let body = json!({
        "query": INTROSPECTION_QUERY,
        "operationName": "IntrospectionQuery",
    });
    let http = http::Client::new();
    let mut builder = http
        .post(endpoint)
        .json(body)
        .timeout(INTROSPECTION_TIMEOUT);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    if insecure {
        builder = builder.insecure(true);
    }
    let resp = builder.send().await.with_context(|| "introspection POST")?;
    Ok(resp.text())
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::prelude::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn drift_report_flags_mismatch() {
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
        let cfg = Config::new(server.uri(), "tok");
        let r = check_drift(cfg).await.unwrap();
        assert_eq!(r.probed_version, "7.3.1");
        assert!(
            !r.identical,
            "tiny mock schema should not match embedded one"
        );
        let embedded = r.embedded_sha256.expect("7.3.1 is committed");
        assert_eq!(embedded.len(), 64);
        assert_ne!(embedded, r.live_sha256);
    }

    #[test]
    fn drift_compares_schemas_not_bytes() {
        let (_, committed) = crate::generated::SCHEMAS[0];
        let v: Value = serde_json::from_str(committed).unwrap();
        assert!(same_schema(
            committed,
            &serde_json::to_string_pretty(&v).unwrap()
        ));
        assert!(!same_schema(committed, r#"{"data":{"__schema":{}}}"#));
    }

    #[test]
    fn introspection_requests_what_codegen_needs() {
        for field in ["inputFields", "possibleTypes", "interfaces", "directives"] {
            assert!(INTROSPECTION_QUERY.contains(field), "{field}");
        }
    }

    #[tokio::test]
    async fn a_stalled_host_times_out() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(5)))
            .mount(&server)
            .await;
        let cfg = Config::new(server.uri(), "tok");
        let e = bounded(
            &cfg.endpoint(),
            std::time::Duration::from_millis(50),
            check_drift_inner(cfg.clone()),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("timed out"), "{e}");
    }

    #[tokio::test]
    async fn writes_versioned_file_and_returns_hash() {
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

        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config::new(server.uri(), "tok");
        let out = schema_pull(cfg, tmp.path()).await.unwrap();

        assert_eq!(out.version, "7.3.1");
        assert!(out.path.ends_with("7.3.1.introspection.json"));
        assert!(out.path.exists());
        assert_eq!(out.sha256.len(), 64);
        assert!(out.bytes > 0);
    }
}
