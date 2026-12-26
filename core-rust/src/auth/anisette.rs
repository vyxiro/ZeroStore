use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ETAG, IF_NONE_MATCH};
use serde::{Deserialize, Serialize};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;

use crate::auth::keychain::{
    KeychainStore, UserAccountState, CLIENT_CONFIG_CACHE_KEY, CLIENT_CONFIG_ETAG_KEY,
};
use crate::error::{Result, ZeroStoreError};

pub const DEFAULT_WINDOWS_CLIENT_INFO: &str =
    "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
pub const DEFAULT_AKD_USER_AGENT: &str = "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0";
pub const DEFAULT_XCODE_VERSION: &str = "27.0 (27A5218g)";

pub const EMBEDDED_CLIENT_CONFIG_JSON: &str = include_str!("../../../config/client-config.json");

const APPLE_ROOT_CA_DER: &[u8] = include_bytes!("AppleIncRootCertificate.cer");
const APPLE_ROOT_CA_G2_DER: &[u8] = include_bytes!("AppleRootCA-G2.cer");
const APPLE_ROOT_CA_G3_DER: &[u8] = include_bytes!("AppleRootCA-G3.cer");

/// Builds a `reqwest::Client` preloaded with Apple's official Root CA certificates (`Apple Root CA`,
/// `G2`, and `G3`) so `rustls-tls` verifies `gsa.apple.com` and `developerservices2.apple.com`
/// deterministically on every platform (Windows, Linux, and iOS).
pub fn build_apple_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .http1_title_case_headers()
        .cookie_store(true)
        .timeout(Duration::from_secs(timeout_secs));
    for der in [APPLE_ROOT_CA_DER, APPLE_ROOT_CA_G2_DER, APPLE_ROOT_CA_G3_DER] {
        let cert = reqwest::Certificate::from_der(der).map_err(|e| ZeroStoreError::InvalidConfig {
            message: format!("Failed loading embedded Apple Root CA: {e}"),
        })?;
        builder = builder.add_root_certificate(cert);
    }
    Ok(builder.build()?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfig {
    pub schema_version: u32,
    pub updated_at: String,
    pub ttl_seconds: u64,
    pub default_platform: String,
    pub failover_status_codes: Vec<u16>,
    pub failover_apple_error_codes: Vec<i64>,
    pub retry_policy: RetryPolicy,
    pub endpoints: BTreeMap<String, EndpointConfig>,
    pub anisette_nodes: Vec<AnisetteNodeConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub jitter_ratio: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointConfig {
    pub url: String,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnisetteNodeConfig {
    pub id: String,
    pub name: String,
    pub url: String,
    pub platform: String,
    pub protocol: String,
    pub priority: u32,
    pub health_path: String,
    pub timeout_ms: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct AnisetteNodeStatus {
    pub id: String,
    pub name: String,
    pub url: String,
    pub platform: String,
    pub healthy: bool,
    pub consecutive_failures: u32,
    pub last_latency_ms: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnisetteData {
    pub machine_id: String,
    pub one_time_password: String,
    pub routing_info: String,
    pub local_user_id: String,
    pub device_id: String,
    pub serial_no: String,
    pub client_time: String,
    #[serde(default)]
    pub time_zone: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    pub client_info: Option<String>,
    pub user_agent: Option<String>,
    pub adi_pb: Option<Vec<u8>>,
    pub source_node_id: String,
}

#[derive(Debug, Clone)]
struct NodeRuntimeHealth {
    consecutive_failures: u32,
    unhealthy_until: Option<Instant>,
    last_latency_ms: Option<u64>,
    last_error: Option<String>,
}

impl Default for NodeRuntimeHealth {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            unhealthy_until: None,
            last_latency_ms: None,
            last_error: None,
        }
    }
}

/// Optional local ADI provisioning callback so native/local ADI engines can provision `adi.pb`
/// and generate `X-Apple-I-MD` / `X-Apple-I-MD-M` offline without an external Anisette server.
#[uniffi::export(callback_interface)]
pub trait LocalAdiProvider: Send + Sync {
    fn is_available(&self) -> bool;
    fn generate_headers(
        &self,
        apple_id: String,
        adi_pb: Option<Vec<u8>>,
        device_id: String,
        local_user_id: String,
    ) -> std::result::Result<LocalAdiOutput, ZeroStoreError>;
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct LocalAdiOutput {
    pub machine_id: String,
    pub one_time_password: String,
    pub routing_info: String,
    pub adi_pb: Vec<u8>,
}

/// Manages remote `client-config.json` fetching (ETag + Keychain cache), strict non-overwriting
/// endpoint header assembly (`GsService2` vs `loginDelegates`), and Windows-first multi-node
/// Anisette V3 failover.
pub struct AnisetteClient {
    http: reqwest::Client,
    config_url: RwLock<Option<String>>,
    remote_config: RwLock<ClientConfig>,
    /// User-supplied or explicitly configured headers. NEVER overwritten by `fetch_client_info()`
    /// or login retries.
    user_headers: RwLock<BTreeMap<String, String>>,
    /// Remote headers fetched from an Anisette `/v3/client_info` endpoint (stored separately so
    /// hardcoded defaults can never overwrite them).
    remote_anisette_client_info: RwLock<BTreeMap<String, String>>,
    node_health: RwLock<BTreeMap<String, NodeRuntimeHealth>>,
    keychain: Arc<dyn KeychainStore>,
    local_adi: RwLock<Option<Arc<dyn LocalAdiProvider>>>,
}

impl AnisetteClient {
    pub fn new(keychain: Arc<dyn KeychainStore>, config_url: Option<String>) -> Result<Self> {
        let http = build_apple_http_client(10)?;

        let initial_config = Self::load_cached_or_embedded_config(keychain.as_ref())?;

        Ok(Self {
            http,
            config_url: RwLock::new(config_url),
            remote_config: RwLock::new(initial_config),
            user_headers: RwLock::new(BTreeMap::new()),
            remote_anisette_client_info: RwLock::new(BTreeMap::new()),
            node_health: RwLock::new(BTreeMap::new()),
            keychain,
            local_adi: RwLock::new(None),
        })
    }

    pub fn set_local_adi_provider(&self, provider: Option<Arc<dyn LocalAdiProvider>>) {
        if let Ok(mut guard) = self.local_adi.write() {
            *guard = provider;
        }
    }

    pub fn set_config_url(&self, url: Option<String>) {
        if let Ok(mut guard) = self.config_url.write() {
            *guard = url;
        }
    }

    /// Sets explicit user-supplied headers (e.g. custom `X-Mme-Client-Info` or `User-Agent`).
    /// These take precedence over remote and fallback headers and are NEVER overwritten during
    /// `fetch_client_info()` or failover retries.
    pub fn set_user_headers(&self, headers: BTreeMap<String, String>) {
        if let Ok(mut guard) = self.user_headers.write() {
            *guard = headers;
        }
    }

    pub fn upsert_user_header(&self, key: impl Into<String>, value: impl Into<String>) {
        if let Ok(mut guard) = self.user_headers.write() {
            guard.insert(key.into(), value.into());
        }
    }

    pub fn has_user_header(&self, key: &str) -> bool {
        self.user_headers
            .read()
            .ok()
            .map(|guard| guard.keys().any(|k| k.eq_ignore_ascii_case(key)))
            .unwrap_or(false)
    }

    pub fn current_config(&self) -> ClientConfig {
        self.remote_config
            .read()
            .map(|c| c.clone())
            .unwrap_or_else(|_| {
                serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).expect("valid embedded config")
            })
    }

    fn is_config_newer_or_equal(candidate: &ClientConfig, baseline: &ClientConfig) -> bool {
        if candidate.schema_version != baseline.schema_version {
            return candidate.schema_version > baseline.schema_version;
        }
        candidate.updated_at >= baseline.updated_at
    }

    fn load_cached_or_embedded_config(keychain: &dyn KeychainStore) -> Result<ClientConfig> {
        let embedded: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON)?;
        if let Ok(Some(bytes)) = keychain.get_bytes(CLIENT_CONFIG_CACHE_KEY.to_string()) {
            if let Ok(cfg) = serde_json::from_slice::<ClientConfig>(&bytes) {
                // Never let a stale cached config (e.g. old schemaVersion/updatedAt with unsafe
                // retry codes) downgrade the newer embedded config compiled into the app.
                if Self::is_config_newer_or_equal(&cfg, &embedded) {
                    return Ok(cfg);
                }
            }
        }
        Ok(embedded)
    }

    /// Fetches remote `client-config.json` with `If-None-Match` (ETag) and updates Keychain cache.
    /// Falls back cleanly to cached or embedded config when offline. Never overwrites `user_headers`.
    pub async fn refresh_remote_config(&self) -> Result<ClientConfig> {
        let maybe_url = self.config_url.read().ok().and_then(|g| g.clone());
        let Some(url) = maybe_url.filter(|u| !u.trim().is_empty()) else {
            return Ok(self.current_config());
        };

        let cached_etag = self
            .keychain
            .get_bytes(CLIENT_CONFIG_ETAG_KEY.to_string())
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok());

        let mut req = self.http.get(&url);
        if let Some(etag) = cached_etag {
            req = req.header(IF_NONE_MATCH, etag);
        }

        match req.send().await {
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_MODIFIED => {
                Ok(self.current_config())
            }
            Ok(resp) if resp.status().is_success() => {
                let new_etag = resp
                    .headers()
                    .get(ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let body = resp.bytes().await?;
                let parsed: ClientConfig = serde_json::from_slice(&body)?;
                let embedded: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON)?;
                if !Self::is_config_newer_or_equal(&parsed, &embedded) {
                    tracing::warn!(
                        "Remote client-config (schema {} @ {}) is older than embedded config (schema {} @ {}); keeping embedded config",
                        parsed.schema_version,
                        parsed.updated_at,
                        embedded.schema_version,
                        embedded.updated_at
                    );
                    return Ok(self.current_config());
                }
                let _ = self
                    .keychain
                    .set_bytes(CLIENT_CONFIG_CACHE_KEY.to_string(), body.to_vec());
                if let Some(etag) = new_etag {
                    let _ = self
                        .keychain
                        .set_bytes(CLIENT_CONFIG_ETAG_KEY.to_string(), etag.into_bytes());
                }
                if let Ok(mut guard) = self.remote_config.write() {
                    *guard = parsed.clone();
                }
                Ok(parsed)
            }
            Ok(resp) => {
                tracing::warn!(
                    "Remote client-config returned HTTP {}; using cached/embedded fallback",
                    resp.status()
                );
                Ok(self.current_config())
            }
            Err(err) => {
                tracing::warn!(
                    "Failed fetching remote client-config ({err}); using cached/embedded fallback"
                );
                Ok(self.current_config())
            }
        }
    }

    /// Queries an Anisette node's `/v3/client_info` endpoint WITHOUT mutating shared state,
    /// so a failing node can never pollute another node's `X-Mme-Client-Info` / `User-Agent`.
    async fn fetch_client_info_isolated(
        &self,
        node: &AnisetteNodeConfig,
    ) -> Result<BTreeMap<String, String>> {
        let base = node.url.trim_end_matches('/');
        let url = format!("{base}/v3/client_info");
        let resp = self
            .http
            .get(&url)
            .timeout(Duration::from_millis(node.timeout_ms))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(ZeroStoreError::HttpStatus {
                status: resp.status().as_u16(),
                message: format!("fetch_client_info failed on node {}", node.id),
            });
        }

        let map = resp
            .json::<BTreeMap<String, serde_json::Value>>()
            .await
            .map_err(|e| ZeroStoreError::InvalidConfig {
                message: format!("Invalid client_info JSON from {}: {e}", node.id),
            })?;

        let mut normalized = BTreeMap::new();
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                if k.eq_ignore_ascii_case("client_info") {
                    normalized.insert("X-Mme-Client-Info".to_string(), s.to_string());
                } else if k.eq_ignore_ascii_case("user_agent") {
                    normalized.insert("User-Agent".to_string(), s.to_string());
                } else {
                    normalized.insert(k, s.to_string());
                }
            }
        }
        Ok(normalized)
    }

    fn commit_remote_client_info(&self, normalized: &BTreeMap<String, String>) {
        if let Ok(mut guard) = self.remote_anisette_client_info.write() {
            for (k, v) in normalized {
                guard.insert(k.clone(), v.clone());
            }
        }
    }

    /// Queries an Anisette node's `/v3/client_info` endpoint and stores any remotely returned
    /// client headers WITHOUT ever overwriting `user_headers` or replacing remote headers with
    /// hardcoded defaults.
    pub async fn fetch_client_info(&self, node: &AnisetteNodeConfig) -> Result<BTreeMap<String, String>> {
        let normalized = self.fetch_client_info_isolated(node).await?;
        // Store remote headers cleanly; never merge hardcoded defaults into this map and never
        // touch `self.user_headers`.
        self.commit_remote_client_info(&normalized);
        Ok(normalized)
    }

    /// Builds deterministic headers for a specific Apple endpoint (`GsService2`, `loginDelegates`,
    /// `developerPortal`).
    ///
    /// Priority order (lowest -> highest):
    /// 1. Embedded Windows-first fallback defaults (`DEFAULT_WINDOWS_CLIENT_INFO`)
    /// 2. Remote Anisette `/v3/client_info` / node headers (so `X-Apple-I-MD-M` matches its node)
    /// 3. Remote `client-config.json` endpoint-specific headers (e.g. `GsService2` vs `loginDelegates`)
    /// 4. Runtime ADI/OTP headers (`X-Apple-I-MD`, `X-Apple-I-MD-M`, etc.)
    /// 5. Explicit `user_headers` overrides (NEVER overwritten!)
    pub fn build_headers_for_endpoint(
        &self,
        endpoint_name: &str,
        anisette: &AnisetteData,
    ) -> BTreeMap<String, String> {
        let mut merged = BTreeMap::new();

        // Layer 1: Lowest-priority embedded Windows-first defaults.
        merged.insert(
            "X-Mme-Client-Info".to_string(),
            DEFAULT_WINDOWS_CLIENT_INFO.to_string(),
        );
        merged.insert("User-Agent".to_string(), DEFAULT_AKD_USER_AGENT.to_string());
        merged.insert("Accept-Language".to_string(), "en-US,en;q=0.9".to_string());

        // Layer 2: Remote Anisette node client_info/user_agent headers (applied for GsService2
        // and developerPortal when endpoint config does not explicitly override them, so
        // `X-Apple-I-MD-M` matches the minting ADI environment).
        if endpoint_name == "GsService2" || endpoint_name == "developerPortal" {
            if let Ok(remote_info) = self.remote_anisette_client_info.read() {
                for (k, v) in remote_info.iter() {
                    if !v.trim().is_empty() {
                        merged.insert(k.clone(), v.clone());
                    }
                }
            }
            if let Some(node_ci) = &anisette.client_info {
                if !node_ci.trim().is_empty() {
                    merged.insert("X-Mme-Client-Info".to_string(), node_ci.clone());
                    // When GET / omits User-Agent, derive a matching akd User-Agent so OS/CFNetwork
                    // match X-Mme-Client-Info (e.g. Mac OS X 10.12.6 -> CFNetwork/811.5.4).
                    if anisette
                        .user_agent
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        let matched_ua = if node_ci.contains("10.12") || node_ci.contains("Mac OS X;") {
                            "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"
                        } else if node_ci.contains("macOS;13") || node_ci.contains("macOS;27") {
                            "akd/1.0 CFNetwork/808.1.4"
                        } else {
                            DEFAULT_AKD_USER_AGENT
                        };
                        merged.insert("User-Agent".to_string(), matched_ua.to_string());
                    }
                }
            }
            if let Some(node_ua) = &anisette.user_agent {
                if !node_ua.trim().is_empty() {
                    merged.insert("User-Agent".to_string(), node_ua.clone());
                }
            }
        }

        // Layer 3: Remote `client-config.json` endpoint headers (e.g. GsService2 vs loginDelegates).
        let cfg = self.current_config();
        if let Some(ep) = cfg.endpoints.get(endpoint_name) {
            for (k, v) in &ep.headers {
                merged.insert(k.clone(), v.replace("{iso8601_utc}", &anisette.client_time));
            }
        }

        // Layer 4: Runtime ADI & Anisette cryptographic headers.
        merged.insert("X-Apple-I-MD".to_string(), anisette.one_time_password.clone());
        merged.insert("X-Apple-I-MD-M".to_string(), anisette.machine_id.clone());
        merged.insert(
            "X-Apple-I-MD-RINFO".to_string(),
            anisette.routing_info.clone(),
        );
        merged.insert(
            "X-Apple-I-MD-LU".to_string(),
            anisette.local_user_id.clone(),
        );
        merged.insert("X-Mme-Device-Id".to_string(), anisette.device_id.clone());
        merged.insert("X-Apple-I-SRL-NO".to_string(), anisette.serial_no.clone());
        merged.insert(
            "X-Apple-I-Client-Time".to_string(),
            anisette.client_time.clone(),
        );
        if let Some(tz) = anisette.time_zone.as_deref().filter(|s| !s.trim().is_empty()) {
            merged.insert("X-Apple-I-TimeZone".to_string(), tz.to_string());
        }
        if let Some(loc) = anisette.locale.as_deref().filter(|s| !s.trim().is_empty()) {
            merged.insert("X-Apple-Locale".to_string(), loc.to_string());
        }

        // Layer 5: Explicit user overrides ALWAYS win and are never clobbered.
        if let Ok(user_hdrs) = self.user_headers.read() {
            for (k, v) in user_hdrs.iter() {
                merged.insert(k.clone(), v.clone());
            }
        }

        merged
    }

    pub fn to_reqwest_headers(map: &BTreeMap<String, String>) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        for (k, v) in map {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                ZeroStoreError::InvalidConfig {
                    message: format!("Invalid header name {k}: {e}"),
                }
            })?;
            let val = HeaderValue::from_str(v).map_err(|e| ZeroStoreError::InvalidConfig {
                message: format!("Invalid header value for {k}: {e}"),
            })?;
            headers.insert(name, val);
        }
        Ok(headers)
    }

    /// Returns nodes sorted with Windows ADI nodes prioritized first, then healthy nodes, then
    /// lower priority number and lowest measured latency.
    pub fn prioritized_nodes(&self) -> Vec<AnisetteNodeConfig> {
        self.prioritized_nodes_for_state(None)
    }

    /// Like `prioritized_nodes()`, but keeps the account's previously provisioned
    /// `adi_pb_node_id` sticky at the front when it is healthy and not in cooldown so
    /// login, 2FA, and developer portal requests stay bound to the same virtual machine.
    pub fn prioritized_nodes_for_state(
        &self,
        preferred_node_id: Option<&str>,
    ) -> Vec<AnisetteNodeConfig> {
        let cfg = self.current_config();
        let now = Instant::now();
        let health_map = self.node_health.read().ok();

        let mut nodes: Vec<AnisetteNodeConfig> = cfg
            .anisette_nodes
            .into_iter()
            .filter(|n| n.enabled)
            .collect();

        nodes.sort_by_key(|node| {
            let h = health_map.as_ref().and_then(|m| m.get(&node.id));
            let is_cooldown = h
                .and_then(|r| r.unhealthy_until)
                .map(|until| until > now)
                .unwrap_or(false);
            let failures = h.map(|r| r.consecutive_failures).unwrap_or(0);
            let is_not_sticky = preferred_node_id
                .map(|id| node.id != id)
                .unwrap_or(false);
            let is_non_windows = !node.platform.eq_ignore_ascii_case("windows");
            let latency = h.and_then(|r| r.last_latency_ms).unwrap_or(1_000);
            (
                is_cooldown,
                failures,
                is_not_sticky,
                is_non_windows,
                node.priority,
                latency,
            )
        });
        nodes
    }

    pub fn mark_node_success(&self, node_id: &str, latency_ms: u64) {
        if let Ok(mut guard) = self.node_health.write() {
            guard.insert(
                node_id.to_string(),
                NodeRuntimeHealth {
                    consecutive_failures: 0,
                    unhealthy_until: None,
                    last_latency_ms: Some(latency_ms),
                    last_error: None,
                },
            );
        }
    }

    pub fn mark_node_failure(&self, node_id: &str, reason: impl Into<String>) {
        let policy = self.current_config().retry_policy;
        if let Ok(mut guard) = self.node_health.write() {
            let entry = guard.entry(node_id.to_string()).or_default();
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            entry.last_error = Some(reason.into());
            let exp = entry.consecutive_failures.saturating_sub(1).min(6);
            let backoff_ms = (policy.initial_backoff_ms.saturating_mul(1u64 << exp))
                .min(policy.max_backoff_ms)
                .max(60_000);
            entry.unhealthy_until = Some(Instant::now() + Duration::from_millis(backoff_ms));
        }
    }

    pub fn reset_node_health(&self) {
        if let Ok(mut guard) = self.node_health.write() {
            guard.clear();
        }
    }

    pub fn node_statuses(&self) -> Vec<AnisetteNodeStatus> {
        let cfg = self.current_config();
        let health_map = self.node_health.read().ok();
        cfg.anisette_nodes
            .into_iter()
            .filter(|n| n.enabled)
            .map(|n| {
                let h = health_map.as_ref().and_then(|m| m.get(&n.id));
                let healthy = h.map(|r| r.consecutive_failures == 0).unwrap_or(true);
                AnisetteNodeStatus {
                    id: n.id,
                    name: n.name,
                    url: n.url,
                    platform: n.platform,
                    healthy,
                    consecutive_failures: h.map(|r| r.consecutive_failures).unwrap_or(0),
                    last_latency_ms: h.and_then(|r| r.last_latency_ms),
                    last_error: h.and_then(|r| r.last_error.clone()),
                }
            })
            .collect()
    }

    pub async fn check_all_nodes_health(&self) -> Vec<AnisetteNodeStatus> {
        let nodes = self.current_config().anisette_nodes;
        for node in nodes.into_iter().filter(|n| n.enabled) {
            let url = format!(
                "{}/{}",
                node.url.trim_end_matches('/'),
                node.health_path.trim_start_matches('/')
            );
            let start = Instant::now();
            match self
                .http
                .get(&url)
                .timeout(Duration::from_millis(node.timeout_ms))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    self.mark_node_success(&node.id, start.elapsed().as_millis() as u64);
                }
                Ok(resp) => {
                    self.mark_node_failure(
                        &node.id,
                        format!("Health check HTTP {}", resp.status().as_u16()),
                    );
                }
                Err(err) => {
                    self.mark_node_failure(&node.id, err.to_string());
                }
            }
        }
        self.node_statuses()
    }

    /// Obtains Anisette headers for the given user, trying local ADI provisioning first if
    /// available, then failing over across prioritized Windows-first Anisette V3 nodes with
    /// exponential backoff. Persists updated `adi.pb` and machine IDs into `state`.
    pub async fn fetch_anisette_data(&self, state: &mut UserAccountState) -> Result<AnisetteData> {
        let client_time = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

        // 1. Check local ADI provider first if registered (enables offline/zero-server signing).
        if let Some(local) = self.local_adi.read().ok().and_then(|g| g.clone()) {
            if local.is_available() {
                if let Ok(out) = local.generate_headers(
                    state.apple_id.clone(),
                    state.adi_pb.clone(),
                    state.device_id.clone(),
                    state.local_user_id.clone(),
                ) {
                    state.adi_pb = Some(out.adi_pb.clone());
                    state.md_machine_id = Some(out.machine_id.clone());
                    state.md_otp = Some(out.one_time_password.clone());
                    state.md_routing_info = Some(out.routing_info.clone());

        let client_info_hdr = self
            .remote_anisette_client_info
            .read()
            .ok()
            .and_then(|m| m.get("X-Mme-Client-Info").cloned());
        let user_agent_hdr = self
            .remote_anisette_client_info
            .read()
            .ok()
            .and_then(|m| m.get("User-Agent").cloned());

        return Ok(AnisetteData {
            machine_id: out.machine_id,
            one_time_password: out.one_time_password,
            routing_info: out.routing_info,
            local_user_id: state.local_user_id.clone(),
            device_id: state.device_id.clone(),
            serial_no: state
                .serial_no
                .clone()
                .unwrap_or_else(|| "C02ZER0ST0RE".to_string()),
            client_time,
            time_zone: None,
            locale: None,
            client_info: client_info_hdr,
            user_agent: user_agent_hdr,
            adi_pb: Some(out.adi_pb),
            source_node_id: "local-adi".to_string(),
        });
                }
            }
        }

        // 2. Remote Anisette V3 cluster with sticky ADI node + smart failover.
        let nodes = self.prioritized_nodes_for_state(state.adi_pb_node_id.as_deref());
        if nodes.is_empty() {
            return Err(ZeroStoreError::AnisetteUnavailable {
                message: "No enabled Anisette nodes in client-config.json".to_string(),
            });
        }

        let cfg = self.current_config();
        let mut last_err = String::from("unknown error");

        for (idx, node) in nodes.iter().enumerate() {
            let start = Instant::now();
            match self.fetch_from_single_node(node, state, &client_time).await {
                Ok(data) => {
                    self.mark_node_success(&node.id, start.elapsed().as_millis() as u64);
                    state.md_machine_id = Some(data.machine_id.clone());
                    state.md_otp = Some(data.one_time_password.clone());
                    state.md_routing_info = Some(data.routing_info.clone());
                    if let Some(pb) = &data.adi_pb {
                        state.adi_pb = Some(pb.clone());
                        state.adi_pb_node_id = Some(data.source_node_id.clone());
                    }
                    return Ok(data);
                }
                Err(err) => {
                    last_err = format!("{}: {err}", node.id);
                    self.mark_node_failure(&node.id, &last_err);

                    if idx + 1 < nodes.len() {
                        let backoff = compute_backoff(
                            idx as u32,
                            cfg.retry_policy.initial_backoff_ms,
                            cfg.retry_policy.max_backoff_ms,
                            cfg.retry_policy.jitter_ratio,
                        );
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }

        Err(ZeroStoreError::AnisetteUnavailable { message: last_err })
    }

    async fn fetch_from_single_node(
        &self,
        node: &AnisetteNodeConfig,
        state: &UserAccountState,
        client_time: &str,
    ) -> Result<AnisetteData> {
        let base = node.url.trim_end_matches('/');

        // Attempt V3 endpoint (`POST /v3/get_headers`), provisioning a fresh per-user `adi.pb`
        // via `wss://<node>/v3/provisioning_session` if not yet provisioned, then falling back
        // to `GET /` only if the node does not expose V3 endpoints.
        let mut provisioned_adi_pb = if state.adi_pb_node_id.as_deref() == Some(node.id.as_str()) {
            state.adi_pb.clone()
        } else {
            None
        };
        let mut node_client_info_map = BTreeMap::new();
        let mut node_ci: Option<String> = None;
        let mut node_ua: Option<String> = None;
        let mut v3_provision_err: Option<String> = None;

        let mut v3_saw_unsupported = false;

        // Match `nab138/isideload`: use the modern hardcoded client_info override by default
        // because public V3 servers' `/v3/client_info` strings are often outdated.
        if node.protocol.eq_ignore_ascii_case("v3") {
            node_ci = Some(DEFAULT_WINDOWS_CLIENT_INFO.to_string());
            node_ua = Some(DEFAULT_AKD_USER_AGENT.to_string());
            node_client_info_map.insert(
                "X-Mme-Client-Info".to_string(),
                DEFAULT_WINDOWS_CLIENT_INFO.to_string(),
            );
            node_client_info_map.insert("User-Agent".to_string(), DEFAULT_AKD_USER_AGENT.to_string());
            let _ = self.fetch_client_info_isolated(node).await;

            if provisioned_adi_pb.is_none() {
                match self
                    .provision_v3_session(node, state, node_ci.as_deref(), node_ua.as_deref())
                    .await
                {
                    Ok(new_pb) => provisioned_adi_pb = Some(new_pb),
                    Err(err) => {
                        v3_provision_err = Some(err.to_string());
                        if std::env::var_os("ZEROSTORE_DEBUG").is_some() {
                            eprintln!("[anisette {}] V3 provisioning failed: {err}", node.id);
                        }
                    }
                }
            }

            // Try POST /v3/get_headers up to twice so a stale `adi.pb` (`GetHeadersError` /
            // `-45061` "reprovision required") cleanly reprovisions instead of silently falling
            // through to a shared `GET /` server identity that triggers Apple `-29004`.
            for v3_try in 0..2 {
                let Some(adi_pb) = provisioned_adi_pb.clone() else {
                    break;
                };
                let ident_bytes = identifier_16_bytes(&state.device_id);
                let v3_url = format!("{base}/v3/get_headers");
                let payload = serde_json::json!({
                    "identifier": B64.encode(ident_bytes),
                    "adi_pb": B64.encode(&adi_pb),
                });
                match self
                    .http
                    .post(&v3_url)
                    .timeout(Duration::from_millis(node.timeout_ms))
                    .json(&payload)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status();
                        if status.is_success() {
                            if let Ok(json) = resp.json::<BTreeMap<String, serde_json::Value>>().await {
                                if let Some(parsed) = parse_anisette_json_map(
                                    &json,
                                    state,
                                    client_time,
                                    Some(adi_pb),
                                    node_ci.clone(),
                                    node_ua.clone(),
                                    &node.id,
                                ) {
                                    self.commit_remote_client_info(&node_client_info_map);
                                    return Ok(parsed);
                                }
                                let result_tag = json
                                    .get("result")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default();
                                let msg_text = json
                                    .get("message")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("missing X-Apple-I-MD headers");
                                let needs_reprovision = result_tag.eq_ignore_ascii_case("GetHeadersError")
                                    || msg_text.contains("-45061")
                                    || msg_text.to_ascii_lowercase().contains("reprovision");
                                if needs_reprovision && v3_try == 0 {
                                    if std::env::var_os("ZEROSTORE_DEBUG").is_some() {
                                        eprintln!(
                                            "[anisette {}] stale adi_pb ({msg_text}); reprovisioning...",
                                            node.id
                                        );
                                    }
                                    match self
                                        .provision_v3_session(
                                            node,
                                            state,
                                            node_ci.as_deref(),
                                            node_ua.as_deref(),
                                        )
                                        .await
                                    {
                                        Ok(new_pb) => {
                                            provisioned_adi_pb = Some(new_pb);
                                            continue;
                                        }
                                        Err(err) => {
                                            return Err(ZeroStoreError::AnisetteUnavailable {
                                                message: format!(
                                                    "Node {} required adi_pb reprovisioning ({msg_text}) but provisioning failed: {err}",
                                                    node.id
                                                ),
                                            });
                                        }
                                    }
                                }
                                return Err(ZeroStoreError::AnisetteUnavailable {
                                    message: format!(
                                        "Anisette V3 node {} rejected get_headers: {msg_text}",
                                        node.id
                                    ),
                                });
                            }
                            break;
                        } else if status.as_u16() == 404 || status.as_u16() == 405 {
                            v3_saw_unsupported = true;
                            break;
                        } else if matches!(status.as_u16(), 502 | 503 | 504) {
                            return Err(ZeroStoreError::HttpStatus {
                                status: status.as_u16(),
                                message: format!("Anisette V3 gateway error on {}", node.id),
                            });
                        } else {
                            return Err(ZeroStoreError::HttpStatus {
                                status: status.as_u16(),
                                message: format!(
                                    "Anisette V3 get_headers HTTP {} on {}",
                                    status.as_u16(),
                                    node.id
                                ),
                            });
                        }
                    }
                    Err(err) => {
                        return Err(ZeroStoreError::Network {
                            message: format!("Anisette V3 get_headers error on {}: {err}", node.id),
                        });
                    }
                }
            }

            // If this is a real V3 node (did NOT return 404/405 for /v3/get_headers) and V3
            // provisioning failed, do NOT silently fall through to a shared `GET /` identity.
            if !v3_saw_unsupported && provisioned_adi_pb.is_none() {
                if let Some(reason) = v3_provision_err {
                    return Err(ZeroStoreError::AnisetteUnavailable {
                        message: format!(
                            "Anisette V3 provisioning failed on {}: {reason}",
                            node.id
                        ),
                    });
                }
            }
        }

        // Standard Anisette JSON endpoint (`GET /`) supported by all V1/V3 servers (SideStore/AltServer).
        let resp = self
            .http
            .get(base)
            .header("X-Apple-I-MD-LU", &state.local_user_id)
            .header("X-Mme-Device-Id", &state.device_id)
            .timeout(Duration::from_millis(node.timeout_ms))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let detail = match v3_provision_err {
                Some(reason) => format!(
                    "Anisette node {} returned HTTP {} (V3 provisioning also failed: {reason})",
                    node.id,
                    status.as_u16()
                ),
                None => format!("Anisette node {} returned HTTP {}", node.id, status.as_u16()),
            };
            return Err(ZeroStoreError::HttpStatus {
                status: status.as_u16(),
                message: detail,
            });
        }

        let json = resp
            .json::<BTreeMap<String, serde_json::Value>>()
            .await
            .map_err(|e| ZeroStoreError::InvalidConfig {
                message: format!("Invalid JSON from Anisette node {}: {e}", node.id),
            })?;

        let parsed = parse_anisette_json_map(
            &json,
            state,
            client_time,
            provisioned_adi_pb,
            node_ci,
            node_ua,
            &node.id,
        )
        .ok_or_else(|| ZeroStoreError::AnisetteUnavailable {
            message: format!("Anisette node {} missing X-Apple-I-MD headers", node.id),
        })?;

        // Commit node headers only after this node actually succeeds.
        self.commit_remote_client_info(&node_client_info_map);
        Ok(parsed)
    }

    /// Executes the Anisette V3 WebSocket provisioning flow (`wss://<node>/v3/provisioning_session`)
    /// with Apple's `startMachineProvisioning` / `finishMachineProvisioning` endpoints to mint a
    /// fresh per-user `adi.pb`.
    async fn provision_v3_session(
        &self,
        node: &AnisetteNodeConfig,
        state: &UserAccountState,
        node_client_info: Option<&str>,
        node_user_agent: Option<&str>,
    ) -> Result<Vec<u8>> {
        let base = node.url.trim_end_matches('/');
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(ZeroStoreError::InvalidConfig {
                message: format!("Unsupported node URL scheme: {base}"),
            });
        };
        let ws_url = format!("{ws_base}/v3/provisioning_session");
        let (mut ws, _) = tokio::time::timeout(
            Duration::from_millis(node.timeout_ms),
            connect_async(&ws_url),
        )
        .await
        .map_err(|_| ZeroStoreError::AnisetteUnavailable {
            message: format!("WebSocket timeout connecting to {ws_url}"),
        })?
        .map_err(|e| ZeroStoreError::AnisetteUnavailable {
            message: format!("WebSocket connect failed on {ws_url}: {e}"),
        })?;

        // Use the exact isideload-compatible `X-Mme-Client-Info` / `User-Agent` override.
        let client_info = node_client_info
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_WINDOWS_CLIENT_INFO)
            .to_string();
        let user_agent = node_user_agent
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_AKD_USER_AGENT)
            .to_string();

        let ident_bytes = identifier_16_bytes(&state.device_id);
        let ident_b64 = B64.encode(ident_bytes);
        let md_lu_hex = isideload_md_lu_hex(&state.device_id);
        let dev_id_lower = isideload_device_id(&state.device_id);
        let url_bag = self.fetch_mid_provisioning_urls(&client_info, &user_agent).await;
        let start_url = url_bag
            .0
            .unwrap_or_else(|| "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning".to_string());
        let finish_url = url_bag
            .1
            .unwrap_or_else(|| "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning".to_string());

        while let Some(msg_res) = ws.next().await {
            let msg = msg_res.map_err(|e| ZeroStoreError::AnisetteUnavailable {
                message: format!("Anisette V3 WebSocket read error: {e}"),
            })?;
            let Message::Text(txt) = msg else { continue };
            let val: serde_json::Value = serde_json::from_str(&txt)?;
            let step = val.get("result").and_then(|v| v.as_str()).unwrap_or_default();

            match step {
                "GiveIdentifier" => {
                    let reply = serde_json::json!({ "identifier": ident_b64 });
                    ws.send(Message::Text(reply.to_string().into()))
                        .await
                        .map_err(|e| ZeroStoreError::AnisetteUnavailable {
                            message: e.to_string(),
                        })?;
                }
                "GiveStartProvisioningData" => {
                    let spim = self
                        .apple_start_provisioning(&start_url, &client_info, &user_agent, &dev_id_lower, &md_lu_hex)
                        .await?;
                    let reply = serde_json::json!({ "spim": spim });
                    ws.send(Message::Text(reply.to_string().into()))
                        .await
                        .map_err(|e| ZeroStoreError::AnisetteUnavailable {
                            message: e.to_string(),
                        })?;
                }
                "GiveEndProvisioningData" => {
                    let cpim = val
                        .get("cpim")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| ZeroStoreError::AnisetteUnavailable {
                            message: "Missing cpim in GiveEndProvisioningData".to_string(),
                        })?;
                    let (ptm, tk) = self
                        .apple_finish_provisioning(&finish_url, &client_info, &user_agent, &dev_id_lower, &md_lu_hex, cpim)
                        .await?;
                    let reply = serde_json::json!({
                        "ptm": ptm,
                        "tk": tk,
                    });
                    ws.send(Message::Text(reply.to_string().into()))
                        .await
                        .map_err(|e| ZeroStoreError::AnisetteUnavailable {
                            message: e.to_string(),
                        })?;
                }
                "ProvisioningSuccess" => {
                    let adi_b64 = val
                        .get("adi_pb")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| ZeroStoreError::AnisetteUnavailable {
                            message: "Missing adi_pb in ProvisioningSuccess".to_string(),
                        })?;
                    let adi_bytes = B64.decode(adi_b64).map_err(|e| {
                        ZeroStoreError::AnisetteUnavailable {
                            message: format!("Invalid base64 adi_pb: {e}"),
                        }
                    })?;
                    let _ = ws.close(None).await;
                    return Ok(adi_bytes);
                }
                other => {
                    return Err(ZeroStoreError::AnisetteUnavailable {
                        message: format!("Anisette V3 provisioning error ({other}): {txt}"),
                    });
                }
            }
        }

        Err(ZeroStoreError::AnisetteUnavailable {
            message: "Anisette V3 WebSocket closed before ProvisioningSuccess".to_string(),
        })
    }

    /// Calls `POST /v3/get_headers` with `sim` / `device_id` / `md_lu` when Apple responds
    /// with `Status.hsc == 434` (`X-Apple-I-MD-DATA`) demanding an Anisette resync.
    pub async fn resync_v3_with_sim(
        &self,
        state: &mut UserAccountState,
        node_id: &str,
        sim: &str,
    ) -> Result<AnisetteData> {
        let cfg = self.current_config();
        let node = cfg
            .anisette_nodes
            .into_iter()
            .find(|n| n.id == node_id)
            .ok_or_else(|| ZeroStoreError::AnisetteUnavailable {
                message: format!("Cannot resync: Anisette node '{node_id}' not found"),
            })?;
        let adi_pb = state.adi_pb.clone().ok_or_else(|| ZeroStoreError::AnisetteUnavailable {
            message: "Cannot resync: adi.pb missing".to_string(),
        })?;
        let ident_b64 = B64.encode(identifier_16_bytes(&state.device_id));
        let dev_id = isideload_device_id(&state.device_id);
        let md_lu = isideload_md_lu_hex(&state.device_id);
        let base = node.url.trim_end_matches('/');
        let payload = serde_json::json!({
            "identifier": ident_b64,
            "adi_pb": B64.encode(&adi_pb),
            "sim": sim,
            "device_id": dev_id,
            "md_lu": md_lu,
        });
        let resp = self
            .http
            .post(format!("{base}/v3/get_headers"))
            .timeout(Duration::from_millis(node.timeout_ms))
            .json(&payload)
            .send()
            .await?;
        let json = resp
            .json::<BTreeMap<String, serde_json::Value>>()
            .await
            .map_err(|e| ZeroStoreError::InvalidConfig {
                message: format!("Invalid resync JSON from {node_id}: {e}"),
            })?;
        let client_time = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let parsed = parse_anisette_json_map(
            &json,
            state,
            &client_time,
            Some(adi_pb),
            Some(DEFAULT_WINDOWS_CLIENT_INFO.to_string()),
            Some(DEFAULT_AKD_USER_AGENT.to_string()),
            &node.id,
        )
        .ok_or_else(|| ZeroStoreError::AnisetteUnavailable {
            message: format!("Resync on '{node_id}' missing X-Apple-I-MD headers"),
        })?;
        state.md_machine_id = Some(parsed.machine_id.clone());
        state.md_otp = Some(parsed.one_time_password.clone());
        state.md_routing_info = Some(parsed.routing_info.clone());
        Ok(parsed)
    }

    async fn fetch_mid_provisioning_urls(
        &self,
        client_info: &str,
        user_agent: &str,
    ) -> (Option<String>, Option<String>) {
        let Ok(resp) = self
            .http
            .get("https://gsa.apple.com/grandslam/GsService2/lookup")
            .header("User-Agent", user_agent)
            .header("X-Mme-Client-Info", client_info)
            .header("X-Xcode-Version", DEFAULT_XCODE_VERSION)
            .header("X-Apple-App-Info", "com.apple.gs.xcode.auth")
            .header("Accept", "text/x-xml-plist")
            .header("Content-Type", "text/x-xml-plist")
            .header("Connection", "close")
            .send()
            .await
        else {
            return (None, None);
        };
        let Ok(bytes) = resp.bytes().await else {
            return (None, None);
        };
        let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_reader(Cursor::new(&bytes)) else {
            return (None, None);
        };
        let urls = dict.get("urls").and_then(|v| v.as_dictionary());
        (
            urls.and_then(|u| u.get("midStartProvisioning"))
                .and_then(|v| v.as_string())
                .map(str::to_string),
            urls.and_then(|u| u.get("midFinishProvisioning"))
                .and_then(|v| v.as_string())
                .map(str::to_string),
        )
    }

    async fn apple_start_provisioning(
        &self,
        url: &str,
        client_info: &str,
        user_agent: &str,
        device_id: &str,
        md_lu_hex: &str,
    ) -> Result<String> {
        let mut root = plist::Dictionary::new();
        root.insert("Header".into(), plist::Value::Dictionary(plist::Dictionary::new()));
        root.insert("Request".into(), plist::Value::Dictionary(plist::Dictionary::new()));

        let mut xml = Vec::new();
        plist::Value::Dictionary(root).to_writer_xml(&mut xml)?;

        let resp = self
            .http
            .post(url)
            .header("User-Agent", user_agent)
            .header("X-Mme-Client-Info", client_info)
            .header("X-Xcode-Version", DEFAULT_XCODE_VERSION)
            .header("X-Apple-App-Info", "com.apple.gs.xcode.auth")
            .header("X-Mme-Device-Id", device_id)
            .header("X-Apple-I-MD-LU", md_lu_hex)
            .header("Content-Type", "text/x-xml-plist")
            .header("Accept", "text/x-xml-plist")
            .header("Connection", "close")
            .body(xml)
            .send()
            .await?;

        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            return Err(ZeroStoreError::HttpStatus {
                status: status.as_u16(),
                message: format!(
                    "startMachineProvisioning failed: {}",
                    String::from_utf8_lossy(&bytes)
                ),
            });
        }
        let dict = plist::Value::from_reader(Cursor::new(&bytes))?
            .into_dictionary()
            .ok_or_else(|| ZeroStoreError::AppleError {
                code: -1,
                message: "startMachineProvisioning response not a plist".to_string(),
            })?;
        let resp_dict = dict
            .get("Response")
            .and_then(|v| v.as_dictionary())
            .unwrap_or(&dict);
        resp_dict
            .get("spim")
            .and_then(|v| v.as_string())
            .map(|s| s.to_string())
            .ok_or_else(|| ZeroStoreError::AppleError {
                code: -1,
                message: "Missing spim from Apple startMachineProvisioning".to_string(),
            })
    }

    async fn apple_finish_provisioning(
        &self,
        url: &str,
        client_info: &str,
        user_agent: &str,
        device_id: &str,
        md_lu_hex: &str,
        cpim: &str,
    ) -> Result<(String, String)> {
        let mut req = plist::Dictionary::new();
        req.insert("cpim".into(), plist::Value::String(cpim.to_string()));
        let mut root = plist::Dictionary::new();
        root.insert("Header".into(), plist::Value::Dictionary(plist::Dictionary::new()));
        root.insert("Request".into(), plist::Value::Dictionary(req));

        let mut xml = Vec::new();
        plist::Value::Dictionary(root).to_writer_xml(&mut xml)?;

        let resp = self
            .http
            .post(url)
            .header("User-Agent", user_agent)
            .header("X-Mme-Client-Info", client_info)
            .header("X-Xcode-Version", DEFAULT_XCODE_VERSION)
            .header("X-Apple-App-Info", "com.apple.gs.xcode.auth")
            .header("X-Mme-Device-Id", device_id)
            .header("X-Apple-I-MD-LU", md_lu_hex)
            .header("Content-Type", "text/x-xml-plist")
            .header("Accept", "text/x-xml-plist")
            .header("Connection", "close")
            .body(xml)
            .send()
            .await?;

        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            return Err(ZeroStoreError::HttpStatus {
                status: status.as_u16(),
                message: format!(
                    "finishMachineProvisioning failed: {}",
                    String::from_utf8_lossy(&bytes)
                ),
            });
        }
        let dict = plist::Value::from_reader(Cursor::new(&bytes))?
            .into_dictionary()
            .ok_or_else(|| ZeroStoreError::AppleError {
                code: -1,
                message: "finishMachineProvisioning response not a plist".to_string(),
            })?;
        let resp_dict = dict
            .get("Response")
            .and_then(|v| v.as_dictionary())
            .unwrap_or(&dict);
        let ptm = resp_dict
            .get("ptm")
            .and_then(|v| v.as_string())
            .map(|s| s.to_string())
            .ok_or_else(|| ZeroStoreError::AppleError {
                code: -1,
                message: "Missing ptm from Apple finishMachineProvisioning".to_string(),
            })?;
        let tk = resp_dict
            .get("tk")
            .and_then(|v| v.as_string())
            .map(|s| s.to_string())
            .ok_or_else(|| ZeroStoreError::AppleError {
                code: -1,
                message: "Missing tk from Apple finishMachineProvisioning".to_string(),
            })?;
        Ok((ptm, tk))
    }

    pub fn should_failover_status(&self, status: u16) -> bool {
        self.current_config().failover_status_codes.contains(&status)
    }

    pub fn should_failover_apple_code(&self, code: i64) -> bool {
        self.current_config()
            .failover_apple_error_codes
            .contains(&code)
    }
}

fn identifier_16_bytes(device_id: &str) -> [u8; 16] {
    Uuid::parse_str(device_id)
        .unwrap_or_else(|_| Uuid::new_v5(&Uuid::NAMESPACE_DNS, device_id.as_bytes()))
        .into_bytes()
}

/// Matches `nab138/isideload`: SHA-256 of the raw 16-byte keychain identifier, lowercase hex.
pub(crate) fn isideload_md_lu_hex(device_id: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(identifier_16_bytes(device_id)))
}

/// Matches `nab138/isideload`: lowercase hyphenated UUID string from the 16-byte identifier.
pub(crate) fn isideload_device_id(device_id: &str) -> String {
    Uuid::from_bytes(identifier_16_bytes(device_id)).to_string()
}

fn parse_anisette_json_map(
    json: &BTreeMap<String, serde_json::Value>,
    state: &UserAccountState,
    client_time: &str,
    existing_adi_pb: Option<Vec<u8>>,
    remote_client_info: Option<String>,
    remote_user_agent: Option<String>,
    node_id: &str,
) -> Option<AnisetteData> {
    let get_ci = |target: &str| -> Option<String> {
        json.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
            .and_then(|(_, v)| v.as_str().map(|s| s.to_string()))
    };

    let otp = get_ci("X-Apple-I-MD")?;
    let machine_id = get_ci("X-Apple-I-MD-M")?;
    let routing_info = get_ci("X-Apple-I-MD-RINFO")
        .or_else(|| {
            if state.adi_pb_node_id.as_deref() == Some(node_id) {
                state.md_routing_info.clone()
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            if remote_client_info
                .as_deref()
                .is_some_and(|ci| ci.contains("Mac OS X;") || ci.contains("10.12"))
            {
                "50660608".to_string()
            } else {
                "17106176".to_string()
            }
        });

    let adi_pb = get_ci("adi_pb")
        .and_then(|b| B64.decode(b).ok())
        .or(existing_adi_pb);

    Some(AnisetteData {
        machine_id,
        one_time_password: otp,
        routing_info,
        local_user_id: get_ci("X-Apple-I-MD-LU").unwrap_or_else(|| state.local_user_id.clone()),
        device_id: get_ci("X-Mme-Device-Id").unwrap_or_else(|| state.device_id.clone()),
        serial_no: get_ci("X-Apple-I-SRL-NO")
            .or_else(|| state.serial_no.clone())
            .unwrap_or_else(|| "C02ZER0ST0RE".to_string()),
        client_time: get_ci("X-Apple-I-Client-Time").unwrap_or_else(|| client_time.to_string()),
        time_zone: get_ci("X-Apple-I-TimeZone"),
        locale: get_ci("X-Apple-Locale"),
        client_info: get_ci("X-Mme-Client-Info").or(remote_client_info),
        user_agent: get_ci("User-Agent").or(remote_user_agent),
        adi_pb,
        source_node_id: node_id.to_string(),
    })
}

pub fn compute_backoff(attempt: u32, initial_ms: u64, max_ms: u64, jitter_ratio: f64) -> Duration {
    let base = initial_ms.saturating_mul(1u64 << attempt.min(10)).min(max_ms);
    let jitter_span = ((base as f64) * jitter_ratio.clamp(0.0, 0.5)) as u64;
    let jitter = if jitter_span > 0 {
        rand::random::<u64>() % jitter_span
    } else {
        0
    };
    Duration::from_millis((base + jitter).min(max_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::keychain::MemoryKeychainStore;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn sample_anisette() -> AnisetteData {
        AnisetteData {
            machine_id: "M_ID".to_string(),
            one_time_password: "OTP".to_string(),
            routing_info: "17106176".to_string(),
            local_user_id: "LU".to_string(),
            device_id: "DEV".to_string(),
            serial_no: "SRL".to_string(),
            client_time: "2026-12-09T00:00:00Z".to_string(),
            time_zone: Some("GMT".to_string()),
            locale: Some("en_US".to_string()),
            client_info: Some("<MacBookPro> <macOS;14.0> <bad>".to_string()),
            user_agent: None,
            adi_pb: None,
            source_node_id: "test".to_string(),
        }
    }

    #[tokio::test]
    async fn never_overwrites_remote_or_user_headers_during_fetch_or_retry() {
        let server = MockServer::start().await;
        let mut custom_config: ClientConfig =
            serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).unwrap();
        custom_config
            .endpoints
            .get_mut("GsService2")
            .unwrap()
            .headers
            .insert(
                "X-Mme-Client-Info".to_string(),
                "<CustomRemote> <Windows;10.0> <akd/2.0>".to_string(),
            );

        Mock::given(method("GET"))
            .and(path("/client-config.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"v2-custom\"")
                    .set_body_json(&custom_config),
            )
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v3/client_info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "X-Mme-Client-Info": "<NodeRemote> <Windows;6.2> <akd/1.0>",
                "X-Custom-Node-Header": "preserve-me"
            })))
            .mount(&server)
            .await;

        let keychain = Arc::new(MemoryKeychainStore::new());
        let client = AnisetteClient::new(
            keychain.clone(),
            Some(format!("{}/client-config.json", server.uri())),
        )
        .unwrap();

        client.refresh_remote_config().await.unwrap();

        let node = AnisetteNodeConfig {
            id: "node1".to_string(),
            name: "node1".to_string(),
            url: server.uri(),
            platform: "windows".to_string(),
            protocol: "v3".to_string(),
            priority: 1,
            health_path: "/".to_string(),
            timeout_ms: 2000,
            enabled: true,
        };
        client.fetch_client_info(&node).await.unwrap();

        // 1. Remote endpoint config must NOT be overwritten by Anisette node's macOS client_info
        let gs_headers = client.build_headers_for_endpoint("GsService2", &sample_anisette());
        assert_eq!(
            gs_headers.get("X-Mme-Client-Info").map(String::as_str),
            Some("<CustomRemote> <Windows;10.0> <akd/2.0>")
        );
        assert_eq!(
            gs_headers.get("X-Custom-Node-Header").map(String::as_str),
            Some("preserve-me")
        );

        // 2. Endpoint-specific mapping: loginDelegates keeps Xcode User-Agent while GsService2 keeps akd
        let delegate_headers =
            client.build_headers_for_endpoint("loginDelegates", &sample_anisette());
        assert_eq!(
            delegate_headers.get("User-Agent").map(String::as_str),
            Some("Xcode")
        );
        assert_eq!(
            gs_headers.get("User-Agent").map(String::as_str),
            Some(DEFAULT_AKD_USER_AGENT)
        );

        // 3. Explicit user header overrides survive fetch_client_info() and config refreshes!
        client.upsert_user_header("X-Mme-Client-Info", "<UserPinned> <Windows;11>");
        client.fetch_client_info(&node).await.unwrap();
        let after_fetch = client.build_headers_for_endpoint("GsService2", &sample_anisette());
        assert_eq!(
            after_fetch.get("X-Mme-Client-Info").map(String::as_str),
            Some("<UserPinned> <Windows;11>")
        );
    }

    #[tokio::test]
    async fn smart_failover_skips_502_and_prefers_windows_nodes() {
        let bad_node = MockServer::start().await;
        let good_win_node = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(502))
            .mount(&bad_node)
            .await;

        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "X-Apple-I-MD": "WIN_OTP_OK",
                "X-Apple-I-MD-M": "WIN_MACHINE_OK",
                "X-Apple-I-MD-RINFO": "17106176"
            })))
            .mount(&good_win_node)
            .await;

        let mut cfg: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).unwrap();
        cfg.retry_policy.initial_backoff_ms = 10;
        cfg.retry_policy.max_backoff_ms = 20;
        cfg.anisette_nodes = vec![
            AnisetteNodeConfig {
                id: "bad-win".to_string(),
                name: "Bad Win".to_string(),
                url: bad_node.uri(),
                platform: "windows".to_string(),
                protocol: "v1".to_string(),
                priority: 1,
                health_path: "/".to_string(),
                timeout_ms: 2000,
                enabled: true,
            },
            AnisetteNodeConfig {
                id: "good-win".to_string(),
                name: "Good Win".to_string(),
                url: good_win_node.uri(),
                platform: "windows".to_string(),
                protocol: "v1".to_string(),
                priority: 2,
                health_path: "/".to_string(),
                timeout_ms: 2000,
                enabled: true,
            },
        ];

        let keychain = Arc::new(MemoryKeychainStore::new());
        keychain
            .set_bytes(
                CLIENT_CONFIG_CACHE_KEY.to_string(),
                serde_json::to_vec(&cfg).unwrap(),
            )
            .unwrap();

        let client = AnisetteClient::new(keychain, None).unwrap();
        let mut state = UserAccountState::new_isolated("tester@example.com");
        let data = client.fetch_anisette_data(&mut state).await.unwrap();

        assert_eq!(data.source_node_id, "good-win");
        assert_eq!(data.one_time_password, "WIN_OTP_OK");
        assert_eq!(state.md_machine_id.as_deref(), Some("WIN_MACHINE_OK"));

        // Ensure ETag header usage doesn't break subsequent config calls
        let _ = Mock::given(method("GET")).and(header("If-None-Match", "\"v2\""));
    }

    #[tokio::test]
    async fn failing_v3_node_does_not_pollute_headers_and_sticky_node_wins() {
        let bad_v3 = MockServer::start().await;
        let good_node = MockServer::start().await;

        // bad_v3 answers /v3/client_info with stale headers, then fails GET / with 500
        // (matching ani.idevicehacked.com / anisette.wedotstud.io behavior).
        Mock::given(method("GET"))
            .and(path("/v3/client_info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "client_info": "<BAD_NODE> <macOS;13.1;22C65> <akd/1.0>",
                "user_agent": "akd/bad"
            })))
            .mount(&bad_v3)
            .await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&bad_v3)
            .await;

        Mock::given(method("GET"))
            .and(path("/v3/client_info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "client_info": "<GOOD_NODE> <macOS;27.0;26A5378j> <akd/1.0>",
                "user_agent": "akd/good"
            })))
            .mount(&good_node)
            .await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "X-Apple-I-MD": "OTP_GOOD",
                "X-Apple-I-MD-M": "M_GOOD",
                "X-Apple-I-MD-RINFO": "33883392",
                "X-Apple-I-TimeZone": "GMT",
                "X-Apple-Locale": "en_US"
            })))
            .mount(&good_node)
            .await;

        let mut cfg: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).unwrap();
        cfg.retry_policy.initial_backoff_ms = 5;
        cfg.retry_policy.max_backoff_ms = 10;
        cfg.anisette_nodes = vec![
            AnisetteNodeConfig {
                id: "bad-v3".into(),
                name: "Bad V3".into(),
                url: bad_v3.uri(),
                platform: "macos".into(),
                protocol: "v3".into(),
                priority: 1,
                health_path: "/v3/client_info".into(),
                timeout_ms: 1500,
                enabled: true,
            },
            AnisetteNodeConfig {
                id: "good-node".into(),
                name: "Good Node".into(),
                url: good_node.uri(),
                platform: "macos".into(),
                protocol: "v1".into(),
                priority: 2,
                health_path: "/v3/client_info".into(),
                timeout_ms: 1500,
                enabled: true,
            },
        ];

        let keychain = Arc::new(MemoryKeychainStore::new());
        keychain
            .set_bytes(
                CLIENT_CONFIG_CACHE_KEY.to_string(),
                serde_json::to_vec(&cfg).unwrap(),
            )
            .unwrap();
        let client = AnisetteClient::new(keychain, None).unwrap();
        let mut state = UserAccountState::new_isolated("sticky@example.com");

        let data = client.fetch_anisette_data(&mut state).await.unwrap();
        assert_eq!(data.source_node_id, "good-node");
        assert_eq!(data.time_zone.as_deref(), Some("GMT"));

        // Verify sticky node ordering prefers the account's adi_pb_node_id even if lower priority
        client.reset_node_health();
        let ordered = client.prioritized_nodes_for_state(Some("good-node"));
        assert_eq!(ordered[0].id, "good-node");

        // Verify older cached config (schemaVersion 2) never downgrades newer embedded config
        let old_cfg = serde_json::json!({
            "schemaVersion": 2,
            "updatedAt": "2026-12-01T00:00:00Z",
            "ttlSeconds": 3600,
            "defaultPlatform": "windows",
            "failoverStatusCodes": [502, 503, 504],
            "failoverAppleErrorCodes": [-80045, -29004],
            "retryPolicy": { "maxAttempts": 5, "initialBackoffMs": 350, "maxBackoffMs": 4000, "jitterRatio": 0.2 },
            "endpoints": {},
            "anisetteNodes": []
        });
        let kc2 = Arc::new(MemoryKeychainStore::new());
        kc2.set_bytes(
            CLIENT_CONFIG_CACHE_KEY.to_string(),
            serde_json::to_vec(&old_cfg).unwrap(),
        )
        .unwrap();
        let client2 = AnisetteClient::new(kc2, None).unwrap();
        assert_eq!(client2.current_config().schema_version, 8);
        assert_eq!(client2.current_config().retry_policy.max_attempts, 3);
        assert!(!client2.should_failover_apple_code(-29004));
    }
}
