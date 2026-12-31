use std::collections::BTreeMap;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{Result, ZeroStoreError};

/// Callback interface implemented by Swift (`KeychainBridge`) using Security.framework
/// (`kSecClassGenericPassword` with `kSecAttrAccessibleAfterFirstUnlock`).
#[uniffi::export(callback_interface)]
pub trait KeychainStore: Send + Sync {
    fn get_bytes(&self, key: String) -> std::result::Result<Option<Vec<u8>>, ZeroStoreError>;
    fn set_bytes(&self, key: String, value: Vec<u8>) -> std::result::Result<(), ZeroStoreError>;
    fn delete_key(&self, key: String) -> std::result::Result<(), ZeroStoreError>;
}

/// Pure-Rust in-memory KeychainStore for unit tests and CLI execution.
#[derive(Debug, Default)]
pub struct MemoryKeychainStore {
    inner: RwLock<BTreeMap<String, Vec<u8>>>,
}

impl MemoryKeychainStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeychainStore for MemoryKeychainStore {
    fn get_bytes(&self, key: String) -> std::result::Result<Option<Vec<u8>>, ZeroStoreError> {
        let guard = self.inner.read().map_err(|_| ZeroStoreError::Keychain {
            message: "Keychain read lock poisoned".to_string(),
        })?;
        Ok(guard.get(&key).cloned())
    }

    fn set_bytes(&self, key: String, value: Vec<u8>) -> std::result::Result<(), ZeroStoreError> {
        let mut guard = self.inner.write().map_err(|_| ZeroStoreError::Keychain {
            message: "Keychain write lock poisoned".to_string(),
        })?;
        guard.insert(key, value);
        Ok(())
    }

    fn delete_key(&self, key: String) -> std::result::Result<(), ZeroStoreError> {
        let mut guard = self.inner.write().map_err(|_| ZeroStoreError::Keychain {
            message: "Keychain write lock poisoned".to_string(),
        })?;
        guard.remove(&key);
        Ok(())
    }
}

/// Per-user isolated virtual device fingerprint, ADI provisioning state,
/// GS session tokens, and 365-day cached development certificate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserAccountState {
    pub apple_id: String,
    /// Deterministic namespace hash used to isolate per-user keychain entries.
    pub account_hash: String,
    /// Virtual machine provisioning blob (`adi.pb`) persisted per user.
    pub adi_pb: Option<Vec<u8>>,
    /// Anisette node ID (or `"local-adi"`) that provisioned `adi_pb`.
    #[serde(default)]
    pub adi_pb_node_id: Option<String>,
    /// Per-user `X-Mme-Device-Id` UUID (uppercase).
    pub device_id: String,
    /// Per-user `X-Apple-I-MD-LU` local user identifier.
    pub local_user_id: String,
    /// Cached `X-Apple-I-MD-M` machine identifier from Anisette / local ADI.
    pub md_machine_id: Option<String>,
    /// Cached `X-Apple-I-MD` one-time provisioning token.
    pub md_otp: Option<String>,
    /// Cached `X-Apple-I-MD-RINFO` routing info.
    pub md_routing_info: Option<String>,
    /// Cached `X-Apple-I-SRL-NO` virtual serial number.
    pub serial_no: Option<String>,
    /// Apple Directory Services ID returned by GrandSlam.
    pub adsid: Option<String>,
    /// IDMS session token.
    pub idms_token: Option<String>,
    /// GrandSlam service tokens keyed by app identifier (e.g. `com.apple.gs.xcode.auth`).
    pub gs_tokens: BTreeMap<String, String>,
    /// Cached 365-day Apple Development certificate PEM.
    pub cached_cert_pem: Option<String>,
    /// Cached RSA private key PEM corresponding to `cached_cert_pem`.
    pub cached_key_pem: Option<String>,
    /// Serial number of the cached development certificate.
    pub cert_serial: Option<String>,
    /// Team ID associated with the cached development certificate.
    pub cert_team_id: Option<String>,
    /// Unix timestamp (seconds) when the cached development certificate expires.
    pub cert_expiry_epoch: Option<i64>,
    /// Unix timestamp (seconds) of the last successful GrandSlam authentication.
    pub last_auth_epoch: Option<i64>,
    /// User-selected Apple Developer team ID (prioritized over defaults).
    #[serde(default)]
    pub selected_team_id: Option<String>,
    /// GrandSlam 32-byte `sk` session key for `o="apptokens"` HMAC + AES-GCM.
    #[serde(default)]
    pub session_key: Option<Vec<u8>>,
    /// Binary `c` cookie returned inside decrypted `spd` for `o="apptokens"`.
    #[serde(default)]
    pub gs_cookie: Option<Vec<u8>>,
    /// When `false` (the default, "cert lock"), ZeroStore refuses to revoke a
    /// development certificate it does not own (machine name other than
    /// ZeroStore/ZeroLoader) or mint a replacement while another sideloading
    /// tool's certificate is active. Silent rotation must be explicitly unlocked.
    #[serde(default)]
    pub allow_cert_rotation: bool,
    /// Persistent Anti-Lock Shield: consecutive non-retryable Apple login failures.
    #[serde(default)]
    pub consecutive_auth_failures: u32,
    /// Unix timestamp (seconds) of the last failed Apple login attempt.
    #[serde(default)]
    pub last_failed_auth_epoch: Option<i64>,
    /// Unix timestamp (seconds) until which new login attempts are blocked locally.
    #[serde(default)]
    pub lockout_until_epoch: Option<i64>,
    /// Last Apple GrandSlam error code recorded by the Anti-Lock Shield.
    #[serde(default)]
    pub last_auth_error_code: Option<i64>,
}

impl UserAccountState {
    pub fn new_isolated(apple_id: &str) -> Self {
        let normalized = normalize_apple_id(apple_id);
        let account_hash = account_namespace(&normalized);

        // Derive deterministic yet isolated per-user virtual device identity so each Apple ID
        // gets its own stable virtual machine identity without cross-account leakage.
        let ns_uuid = Uuid::new_v5(&Uuid::NAMESPACE_DNS, b"dev.zerostore.virtual-device");
        let device_uuid = Uuid::new_v5(&ns_uuid, normalized.as_bytes());
        let local_user_hash = hex::encode(Sha256::digest(device_uuid.as_bytes()));

        Self {
            apple_id: normalized,
            account_hash,
            adi_pb: None,
            adi_pb_node_id: None,
            device_id: device_uuid.to_string().to_uppercase(),
            local_user_id: local_user_hash.to_uppercase(),
            md_machine_id: None,
            md_otp: None,
            md_routing_info: Some("17106176".to_string()),
            serial_no: Some("0".to_string()),
            adsid: None,
            idms_token: None,
            gs_tokens: BTreeMap::new(),
            cached_cert_pem: None,
            cached_key_pem: None,
            cert_serial: None,
            cert_team_id: None,
            cert_expiry_epoch: None,
            last_auth_epoch: None,
            selected_team_id: None,
            session_key: None,
            gs_cookie: None,
            allow_cert_rotation: false,
            consecutive_auth_failures: 0,
            last_failed_auth_epoch: None,
            lockout_until_epoch: None,
            last_auth_error_code: None,
        }
    }

    /// Seconds remaining on the persistent Anti-Lock cooldown (0 if sign-in is allowed).
    pub fn anti_lock_remaining_secs(&self, now_epoch: i64) -> i64 {
        self.lockout_until_epoch
            .map(|until| (until - now_epoch).max(0))
            .unwrap_or(0)
    }

    /// Records a non-retryable Apple login failure and enforces exponential local cooldown:
    /// 60s -> 5m -> 15m (or 30m immediately if Apple already reported account locked).
    ///
    /// Note: `-29004` (rejected Anisette/environment identity checked before the password)
    /// does NOT impose a cooldown lockout, matching `nab138/iloader` and SideStore PR #1842.
    pub fn record_auth_failure(&mut self, error_code: i64, now_epoch: i64) -> i64 {
        if error_code == -29004 {
            return 0;
        }
        self.consecutive_auth_failures = self.consecutive_auth_failures.saturating_add(1);
        self.last_failed_auth_epoch = Some(now_epoch);
        self.last_auth_error_code = Some(error_code);

        let is_account_locked = matches!(error_code, -20209 | -20283 | -20751 | -20757 | -20758);
        let cooldown_secs: i64 = if is_account_locked {
            1800
        } else {
            match self.consecutive_auth_failures {
                1 => 60,
                2 => 300,
                _ => 900,
            }
        };
        self.lockout_until_epoch = Some(now_epoch + cooldown_secs);
        cooldown_secs
    }

    /// Rotates the virtual Anisette device identity (`adi.pb` + `device_id` + `local_user_id`)
    /// while preserving the cached 365-day development certificate + private key.
    pub fn rotate_anisette_identity(&mut self) {
        self.adi_pb = None;
        self.adi_pb_node_id = None;
        self.md_machine_id = None;
        self.md_otp = None;
        self.md_routing_info = None;
        let new_uuid = Uuid::new_v4();
        self.device_id = new_uuid.to_string().to_uppercase();
        self.local_user_id = hex::encode(Sha256::digest(self.device_id.as_bytes())).to_uppercase();
    }

    /// Clears the Anti-Lock cooldown after a successful Apple GrandSlam authentication.
    pub fn clear_auth_failures(&mut self) {
        self.consecutive_auth_failures = 0;
        self.last_failed_auth_epoch = None;
        self.lockout_until_epoch = None;
        self.last_auth_error_code = None;
    }

    /// Clears stale authentication tokens while preserving `adi.pb`, virtual device fingerprint,
    /// and the cached 365-day development certificate + private key.
    pub fn clear_stale_tokens_preserving_adi_and_cert(&mut self) {
        self.adsid = None;
        self.idms_token = None;
        self.gs_tokens.clear();
        self.session_key = None;
        self.gs_cookie = None;
        self.md_otp = None;
        self.last_auth_epoch = None;
    }

    pub fn has_valid_cached_cert(&self, team_id: &str, now_epoch: i64) -> bool {
        let Some(cert) = &self.cached_cert_pem else {
            return false;
        };
        let Some(key) = &self.cached_key_pem else {
            return false;
        };
        if cert.trim().is_empty() || key.trim().is_empty() {
            return false;
        }
        let team_matches = self
            .cert_team_id
            .as_deref()
            .map(|t| t == team_id)
            .unwrap_or(false);
        let not_expired = self
            .cert_expiry_epoch
            .map(|exp| exp > now_epoch + 86_400)
            .unwrap_or(false);
        team_matches && not_expired
    }
}

/// Result of adopting an existing development certificate from a `.p12`.
#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct ImportedP12Summary {
    pub serial: String,
    pub team_id: String,
    pub expiry_epoch: i64,
}

pub fn normalize_apple_id(apple_id: &str) -> String {
    apple_id.trim().to_lowercase()
}

pub fn account_namespace(normalized_apple_id: &str) -> String {
    let digest = Sha256::digest(normalized_apple_id.as_bytes());
    hex::encode(&digest[..16])
}

pub fn account_state_key(apple_id: &str) -> String {
    let normalized = normalize_apple_id(apple_id);
    format!("zerostore.account.{}", account_namespace(&normalized))
}

pub fn adi_pb_key(apple_id: &str) -> String {
    let normalized = normalize_apple_id(apple_id);
    format!("zerostore.adi_pb.{}", account_namespace(&normalized))
}

pub const CLIENT_CONFIG_CACHE_KEY: &str = "zerostore.client_config.json";
pub const CLIENT_CONFIG_ETAG_KEY: &str = "zerostore.client_config.etag";
pub const ACTIVE_APPLE_ID_KEY: &str = "zerostore.active_apple_id";
pub const SAVED_ACCOUNTS_KEY: &str = "zerostore.saved_accounts";

pub fn saved_password_key(apple_id: &str) -> String {
    let normalized = normalize_apple_id(apple_id);
    format!("zerostore.password.{}", account_namespace(&normalized))
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct SavedAccountInfo {
    pub apple_id: String,
    pub has_valid_session: bool,
    pub has_saved_password: bool,
    pub has_cached_cert: bool,
    pub selected_team_id: Option<String>,
    pub is_active: bool,
    /// Serial of this account's cached 365-day development certificate.
    #[serde(default)]
    pub cert_serial: Option<String>,
    /// Team ID that owns this account's cached certificate, if any.
    #[serde(default)]
    pub cert_team_id: Option<String>,
    /// Expiry (unix seconds) of this account's cached certificate.
    #[serde(default)]
    pub cert_expiry_epoch: Option<i64>,
    /// Whether silent cert rotation is unlocked for this account (cert lock off).
    #[serde(default)]
    pub allow_cert_rotation: bool,
}

fn load_saved_account_ids(store: &dyn KeychainStore) -> Result<Vec<String>> {
    match store.get_bytes(SAVED_ACCOUNTS_KEY.to_string())? {
        Some(raw) => Ok(serde_json::from_slice::<Vec<String>>(&raw).unwrap_or_default()),
        None => Ok(Vec::new()),
    }
}

fn save_saved_account_ids(store: &dyn KeychainStore, ids: &[String]) -> Result<()> {
    let encoded = serde_json::to_vec(ids)?;
    store.set_bytes(SAVED_ACCOUNTS_KEY.to_string(), encoded)
}

fn register_saved_account(store: &dyn KeychainStore, apple_id: &str) -> Result<()> {
    let normalized = normalize_apple_id(apple_id);
    if normalized.is_empty() {
        return Ok(());
    }
    let mut ids = load_saved_account_ids(store)?;
    if !ids.iter().any(|existing| existing == &normalized) {
        ids.push(normalized);
        ids.sort();
        save_saved_account_ids(store, &ids)?;
    }
    Ok(())
}

pub fn build_saved_account_info(
    store: &dyn KeychainStore,
    apple_id: &str,
    active_id: Option<&str>,
) -> Result<SavedAccountInfo> {
    let normalized = normalize_apple_id(apple_id);
    let state = load_or_create_user_state(store, &normalized)?;
    let has_valid_session = state.adsid.is_some()
        && state
            .gs_tokens
            .contains_key(crate::auth::grandslam::GS_APP_XCODE);
    let has_saved_password = store
        .get_bytes(saved_password_key(&normalized))?
        .is_some_and(|b| !b.is_empty());
    let has_cached_cert = state.cached_cert_pem.is_some() && state.cached_key_pem.is_some();
    let is_active = active_id
        .map(|a| normalize_apple_id(a) == normalized)
        .unwrap_or(false);
    Ok(SavedAccountInfo {
        apple_id: normalized,
        has_valid_session,
        has_saved_password,
        has_cached_cert,
        selected_team_id: state.selected_team_id,
        is_active,
        cert_serial: state.cert_serial.clone().filter(|s| !s.is_empty()),
        cert_team_id: state.cert_team_id.clone().filter(|s| !s.is_empty()),
        cert_expiry_epoch: state.cert_expiry_epoch,
        allow_cert_rotation: state.allow_cert_rotation,
    })
}

pub fn list_saved_accounts(store: &dyn KeychainStore) -> Result<Vec<SavedAccountInfo>> {
    let active_id = store
        .get_bytes(ACTIVE_APPLE_ID_KEY.to_string())?
        .and_then(|b| String::from_utf8(b).ok());
    let mut ids = load_saved_account_ids(store)?;
    if let Some(active) = &active_id {
        let norm = normalize_apple_id(active);
        if !norm.is_empty() && !ids.iter().any(|i| i == &norm) {
            ids.push(norm);
            ids.sort();
            let _ = save_saved_account_ids(store, &ids);
        }
    }
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Ok(info) = build_saved_account_info(store, &id, active_id.as_deref()) {
            out.push(info);
        }
    }
    Ok(out)
}

pub fn set_active_account(store: &dyn KeychainStore, apple_id: &str) -> Result<SavedAccountInfo> {
    let normalized = normalize_apple_id(apple_id);
    if normalized.is_empty() {
        return Err(ZeroStoreError::InvalidInput {
            message: "Apple ID cannot be empty".to_string(),
        });
    }
    let _ = load_or_create_user_state(store, &normalized)?;
    register_saved_account(store, &normalized)?;
    store.set_bytes(
        ACTIVE_APPLE_ID_KEY.to_string(),
        normalized.as_bytes().to_vec(),
    )?;
    build_saved_account_info(store, &normalized, Some(&normalized))
}

pub fn save_account_password(
    store: &dyn KeychainStore,
    apple_id: &str,
    password: &str,
) -> Result<()> {
    let normalized = normalize_apple_id(apple_id);
    if normalized.is_empty() || password.is_empty() {
        return Ok(());
    }
    register_saved_account(store, &normalized)?;
    store.set_bytes(
        saved_password_key(&normalized),
        password.as_bytes().to_vec(),
    )
}

pub fn get_account_password(store: &dyn KeychainStore, apple_id: &str) -> Result<Option<String>> {
    let raw = store.get_bytes(saved_password_key(apple_id))?;
    Ok(raw
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.is_empty()))
}

pub fn clear_account_password(store: &dyn KeychainStore, apple_id: &str) -> Result<()> {
    store.delete_key(saved_password_key(apple_id))
}

pub fn remove_saved_account(store: &dyn KeychainStore, apple_id: &str) -> Result<()> {
    let normalized = normalize_apple_id(apple_id);
    store.delete_key(account_state_key(&normalized))?;
    store.delete_key(adi_pb_key(&normalized))?;
    store.delete_key(saved_password_key(&normalized))?;

    let mut ids = load_saved_account_ids(store)?;
    ids.retain(|id| id != &normalized);
    save_saved_account_ids(store, &ids)?;

    let active_id = store
        .get_bytes(ACTIVE_APPLE_ID_KEY.to_string())?
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| normalize_apple_id(&s));
    if active_id.as_deref() == Some(normalized.as_str()) {
        if let Some(next) = ids.first() {
            store.set_bytes(ACTIVE_APPLE_ID_KEY.to_string(), next.as_bytes().to_vec())?;
        } else {
            store.delete_key(ACTIVE_APPLE_ID_KEY.to_string())?;
        }
    }
    Ok(())
}

/// Portable, unified ZeroStore session payload bridging ZeroLoader desktop and ZeroStore iOS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroStoreSessionBundle {
    pub version: u32,
    pub exported_at_epoch: i64,
    pub apple_id: String,
    pub account_state: UserAccountState,
    pub pkcs12_base64: Option<String>,
    pub mobiledevicepairing_base64: Option<String>,
    pub rppairing_base64: Option<String>,
}

/// Per-account certificate verdict used by ZeroLoader's pre-flight panel and
/// the phone's Account screen. Combines the locally cached cert with Apple's
/// live certificate list so UIs can say exactly what Bootstrap would do —
/// reuse, mint, or refuse because another tool owns the slot — before any
/// signing happens.
#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct CertStatus {
    pub apple_id: String,
    pub team_id: String,
    /// Serial of this account's cached certificate, if any.
    pub cached_serial: Option<String>,
    pub cached_team_id: Option<String>,
    pub cached_expiry_epoch: Option<i64>,
    /// Apple's live certs for this team (empty when offline/unauthenticated).
    pub live_certs: Vec<crate::developer::portal::DevelopmentCertificateInfo>,
    /// One of: `ready` (cached cert confirmed live), `mint` (slot free),
    /// `foreign` (another tool owns the slot, cert lock on), `replace`
    /// (rotation unlocked — minting would revoke the foreign cert),
    /// `stale` (cached cert no longer live), `offline` (portal unreachable).
    pub verdict: String,
    pub allow_cert_rotation: bool,
    pub message: String,
}

/// Normalizes a certificate serial for comparison (strip separators/case).
pub fn normalize_cert_serial(serial: &str) -> String {
    serial
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Builds the pre-flight verdict from local state + the live cert list.
/// Pure logic (no portal calls) so it is unit-testable offline.
pub fn build_cert_status(
    state: &UserAccountState,
    team_id: &str,
    live_certs: Option<Vec<crate::developer::portal::DevelopmentCertificateInfo>>,
) -> CertStatus {
    let cached_serial = state
        .cert_serial
        .clone()
        .filter(|s| !s.trim().is_empty());
    let cached_norm = cached_serial
        .as_deref()
        .map(normalize_cert_serial)
        .unwrap_or_default();
    let live = live_certs.clone().unwrap_or_default();

    let (verdict, message) = match &live_certs {
        None => (
            "offline".to_string(),
            "Apple portal unreachable — showing the locally cached certificate only.".to_string(),
        ),
        Some(_) if !cached_norm.is_empty() => {
            if live.iter().any(|c| {
                normalize_cert_serial(&c.serial_number) == cached_norm && c.status_code == 0
            }) {
                (
                    "ready".to_string(),
                    format!(
                        "Ready — cached certificate {} is live on team {}. Bootstrap will reuse it.",
                        cached_serial.as_deref().unwrap_or(""),
                        team_id
                    ),
                )
            } else if state.allow_cert_rotation {
                (
                    "mint".to_string(),
                    format!(
                        "Cached certificate {} is no longer live on team {}. Bootstrap will mint a fresh one.",
                        cached_serial.as_deref().unwrap_or(""),
                        team_id
                    ),
                )
            } else {
                (
                    "stale".to_string(),
                    format!(
                        "Cached certificate {} is no longer live on team {} and cert lock is ON. Import a .p12 for this account, or unlock rotation to mint a replacement.",
                        cached_serial.as_deref().unwrap_or(""),
                        team_id
                    ),
                )
            }
        }
        Some(_) => {
            if let Some(foreign) = live
                .iter()
                .find(|c| !c.is_zerostore && c.status_code == 0 && !c.serial_number.is_empty())
            {
                if state.allow_cert_rotation {
                    (
                        "replace".to_string(),
                        format!(
                            "Cert rotation is UNLOCKED for this account: minting would revoke the {} certificate {} (machine \"{}\").",
                            "foreign", foreign.serial_number, foreign.machine_name
                        ),
                    )
                } else {
                    (
                        "foreign".to_string(),
                        format!(
                            "Another tool owns this account's certificate slot: {} (machine \"{}\"). Import that tool's .p12 for this account, or unlock rotation to replace it.",
                            foreign.serial_number, foreign.machine_name
                        ),
                    )
                }
            } else {
                (
                    "mint".to_string(),
                    format!(
                        "No live certificate on team {} — Bootstrap will mint this account's own 365-day certificate.",
                        team_id
                    ),
                )
            }
        }
    };

    CertStatus {
        apple_id: state.apple_id.clone(),
        team_id: team_id.to_string(),
        cached_serial,
        cached_team_id: state.cert_team_id.clone(),
        cached_expiry_epoch: state.cert_expiry_epoch,
        live_certs: live,
        verdict,
        allow_cert_rotation: state.allow_cert_rotation,
        message,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct ImportedSessionSummary {
    pub apple_id: String,
    pub has_adi_pb: bool,
    pub has_cached_cert: bool,
    pub has_session_tokens: bool,
    pub selected_team_id: Option<String>,
    pub mobiledevicepairing_bytes: Option<Vec<u8>>,
    pub rppairing_bytes: Option<Vec<u8>>,
}

pub fn load_or_create_user_state(
    store: &dyn KeychainStore,
    apple_id: &str,
) -> Result<UserAccountState> {
    let key = account_state_key(apple_id);
    let mut state = match store.get_bytes(key)? {
        Some(raw) => serde_json::from_slice::<UserAccountState>(&raw)?,
        None => UserAccountState::new_isolated(apple_id),
    };

    // Always hydrate adi.pb from its dedicated keychain slot if present so isolated
    // machine provisioning survives even partial state updates.
    if let Some(adi_bytes) = store.get_bytes(adi_pb_key(apple_id))? {
        if !adi_bytes.is_empty() {
            state.adi_pb = Some(adi_bytes);
        }
    }
    Ok(state)
}

pub fn save_user_state(store: &dyn KeychainStore, state: &UserAccountState) -> Result<()> {
    if let Some(adi) = &state.adi_pb {
        store.set_bytes(adi_pb_key(&state.apple_id), adi.clone())?;
    }
    let encoded = serde_json::to_vec(state)?;
    store.set_bytes(account_state_key(&state.apple_id), encoded)?;
    register_saved_account(store, &state.apple_id)?;
    store.set_bytes(
        ACTIVE_APPLE_ID_KEY.to_string(),
        state.apple_id.as_bytes().to_vec(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolates_users_and_preserves_adi_on_repair() {
        let store = MemoryKeychainStore::new();
        let mut alice = load_or_create_user_state(&store, "Alice@Example.com").unwrap();
        let bob = load_or_create_user_state(&store, "bob@example.com").unwrap();

        assert_ne!(alice.account_hash, bob.account_hash);
        assert_ne!(alice.device_id, bob.device_id);
        assert_ne!(alice.local_user_id, bob.local_user_id);

        alice.adi_pb = Some(vec![1, 2, 3, 4, 5]);
        alice.md_machine_id = Some("machine-id".to_string());
        alice.adsid = Some("adsid-123".to_string());
        alice
            .gs_tokens
            .insert("com.apple.gs.xcode.auth".to_string(), "tok".to_string());
        alice.cached_cert_pem = Some("CERT".to_string());
        alice.cached_key_pem = Some("KEY".to_string());
        alice.cert_team_id = Some("TEAM123".to_string());
        alice.cert_expiry_epoch = Some(2_000_000_000);
        save_user_state(&store, &alice).unwrap();

        let mut loaded = load_or_create_user_state(&store, "alice@example.com").unwrap();
        loaded.clear_stale_tokens_preserving_adi_and_cert();
        save_user_state(&store, &loaded).unwrap();

        let repaired = load_or_create_user_state(&store, "alice@example.com").unwrap();
        assert!(repaired.adsid.is_none());
        assert!(repaired.gs_tokens.is_empty());
        assert_eq!(repaired.adi_pb, Some(vec![1, 2, 3, 4, 5]));
        assert_eq!(repaired.md_machine_id.as_deref(), Some("machine-id"));
        assert!(repaired.has_valid_cached_cert("TEAM123", 1_700_000_000));
    }

    #[test]
    fn saved_account_info_carries_per_account_cert_fields() {
        let store = MemoryKeychainStore::new();
        let mut alice = load_or_create_user_state(&store, "alice@example.com").unwrap();
        alice.cached_cert_pem = Some("CERT-A".into());
        alice.cached_key_pem = Some("KEY-A".into());
        alice.cert_serial = Some("AA:BB:01".into());
        alice.cert_team_id = Some("TEAMA".into());
        alice.cert_expiry_epoch = Some(2_000_000_000);
        save_user_state(&store, &alice).unwrap();

        let mut bob = load_or_create_user_state(&store, "bob@example.com").unwrap();
        bob.allow_cert_rotation = true;
        save_user_state(&store, &bob).unwrap();

        let accounts = list_saved_accounts(&store).unwrap();
        let a = accounts.iter().find(|x| x.apple_id == "alice@example.com").unwrap();
        assert_eq!(a.cert_serial.as_deref(), Some("AA:BB:01"));
        assert_eq!(a.cert_team_id.as_deref(), Some("TEAMA"));
        assert_eq!(a.cert_expiry_epoch, Some(2_000_000_000));
        assert!(!a.allow_cert_rotation);

        let b = accounts.iter().find(|x| x.apple_id == "bob@example.com").unwrap();
        assert!(b.cert_serial.is_none());
        assert!(b.allow_cert_rotation);
        // Removing alice must not touch bob's cert slot.
        remove_saved_account(&store, "alice@example.com").unwrap();
        let after = list_saved_accounts(&store).unwrap();
        assert_eq!(after.len(), 1);
        assert!(after[0].allow_cert_rotation);
    }

    #[test]
    fn cert_status_verdicts_cover_ready_foreign_replace_and_stale() {
        use crate::developer::portal::DevelopmentCertificateInfo;

        let live = |serial: &str, machine: &str, ours: bool| DevelopmentCertificateInfo {
            serial_number: serial.to_string(),
            name: "Apple Development".to_string(),
            machine_name: machine.to_string(),
            expiration_date: "2030-01-01".to_string(),
            status_code: 0,
            is_zerostore: ours,
        };

        let mut state = UserAccountState::new_isolated("friend@example.com");

        // Slot free -> mint.
        let s = build_cert_status(&state, "TEAMF", Some(vec![]));
        assert_eq!(s.verdict, "mint");

        // Foreign-owned slot + cert lock -> foreign.
        let s = build_cert_status(
            &state,
            "TEAMF",
            Some(vec![live("FF:01", "SideStore", false)]),
        );
        assert_eq!(s.verdict, "foreign");
        assert!(s.message.contains("FF:01"));

        // Rotation unlocked -> replace.
        state.allow_cert_rotation = true;
        let s = build_cert_status(
            &state,
            "TEAMF",
            Some(vec![live("FF:01", "SideStore", false)]),
        );
        assert_eq!(s.verdict, "replace");

        // Cached cert confirmed live -> ready.
        state.allow_cert_rotation = false;
        state.cert_serial = Some("AA BB 02".into());
        state.cert_team_id = Some("TEAMF".into());
        let s = build_cert_status(&state, "TEAMF", Some(vec![live("aabb02", "ZeroStore", true)]));
        assert_eq!(s.verdict, "ready");

        // Cached cert gone + lock on -> stale.
        let s = build_cert_status(
            &state,
            "TEAMF",
            Some(vec![live("FF:01", "SideStore", false)]),
        );
        assert_eq!(s.verdict, "stale");

        // Portal unreachable -> offline.
        let s = build_cert_status(&state, "TEAMF", None);
        assert_eq!(s.verdict, "offline");
    }

    #[test]
    fn manages_multiple_saved_accounts_and_switches_cleanly() {
        let store = MemoryKeychainStore::new();
        let mut alice = load_or_create_user_state(&store, "alice@example.com").unwrap();
        alice.adsid = Some("A1".into());
        alice
            .gs_tokens
            .insert(crate::auth::grandslam::GS_APP_XCODE.into(), "tok-a".into());
        save_user_state(&store, &alice).unwrap();
        save_account_password(&store, "alice@example.com", "pw-alice").unwrap();

        let mut bob = load_or_create_user_state(&store, "bob@example.com").unwrap();
        bob.cached_cert_pem = Some("CERT-B".into());
        bob.cached_key_pem = Some("KEY-B".into());
        save_user_state(&store, &bob).unwrap();

        let accounts = list_saved_accounts(&store).unwrap();
        assert_eq!(accounts.len(), 2);
        assert!(accounts.iter().any(|a| a.apple_id == "alice@example.com" && a.has_valid_session && a.has_saved_password && !a.is_active));
        assert!(accounts.iter().any(|a| a.apple_id == "bob@example.com" && a.has_cached_cert && a.is_active));

        let switched = set_active_account(&store, "alice@example.com").unwrap();
        assert!(switched.is_active);
        assert_eq!(
            get_account_password(&store, "alice@example.com").unwrap().as_deref(),
            Some("pw-alice")
        );

        remove_saved_account(&store, "alice@example.com").unwrap();
        let after = list_saved_accounts(&store).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].apple_id, "bob@example.com");
        assert!(after[0].is_active);
        assert!(get_account_password(&store, "alice@example.com").unwrap().is_none());
    }
}
