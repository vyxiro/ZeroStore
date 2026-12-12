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
        }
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
}
