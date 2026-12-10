use std::env;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, Mutex};

use zerostore_core::auth::anisette::AnisetteClient;
use zerostore_core::auth::keychain::KeychainStore;
use zerostore_core::error::ZeroStoreError;
use zerostore_core::ZeroStoreEngine;

pub const DEFAULT_REMOTE_CONFIG_URL: &str = "https://vyxiro.github.io/ZeroStore/client-config.json";
pub const DEFAULT_SOURCE_JSON_URL: &str = "https://vyxiro.github.io/ZeroStore/source.json";

/// Persistent file-backed KeychainStore shared across ZeroLoader desktop sessions.
pub struct DesktopKeychainStore {
    root: PathBuf,
}

impl DesktopKeychainStore {
    pub fn new(root: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn default_data_dir() -> PathBuf {
        #[cfg(windows)]
        {
            env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(env::temp_dir)
                .join("ZeroLoader")
        }
        #[cfg(target_os = "macos")]
        {
            env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(env::temp_dir)
                .join("Library")
                .join("Application Support")
                .join("ZeroLoader")
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
                .unwrap_or_else(env::temp_dir)
                .join("ZeroLoader")
        }
    }

    fn key_path(&self, key: &str) -> PathBuf {
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        self.root.join(format!("{digest}.bin"))
    }
}

impl KeychainStore for DesktopKeychainStore {
    fn get_bytes(&self, key: String) -> std::result::Result<Option<Vec<u8>>, ZeroStoreError> {
        let path = self.key_path(&key);
        if !path.exists() {
            return Ok(None);
        }
        fs::read(path).map(Some).map_err(|e| ZeroStoreError::Keychain {
            message: e.to_string(),
        })
    }

    fn set_bytes(&self, key: String, value: Vec<u8>) -> std::result::Result<(), ZeroStoreError> {
        let path = self.key_path(&key);
        fs::write(path, value).map_err(|e| ZeroStoreError::Keychain {
            message: e.to_string(),
        })
    }

    fn delete_key(&self, key: String) -> std::result::Result<(), ZeroStoreError> {
        let path = self.key_path(&key);
        if path.exists() {
            fs::remove_file(path).map_err(|e| ZeroStoreError::Keychain {
                message: e.to_string(),
            })?;
        }
        Ok(())
    }
}

pub struct RelayRuntime {
    pub bind_addr: String,
    pub lan_url: String,
    pub apple_id: Option<String>,
    pub udid: Option<String>,
    pub shutdown_tx: Option<oneshot::Sender<()>>,
}

pub struct DesktopAppState {
    pub keychain: Arc<DesktopKeychainStore>,
    pub engine: Arc<ZeroStoreEngine>,
    pub anisette: Arc<AnisetteClient>,
    pub relay: Arc<Mutex<Option<RelayRuntime>>>,
}

impl DesktopAppState {
    pub fn initialize() -> Result<Self, String> {
        let dir = DesktopKeychainStore::default_data_dir();
        let keychain = Arc::new(
            DesktopKeychainStore::new(dir).map_err(|e| format!("Failed creating data dir: {e}"))?,
        );

        struct KeychainAdapter(Arc<DesktopKeychainStore>);
        impl KeychainStore for KeychainAdapter {
            fn get_bytes(
                &self,
                key: String,
            ) -> std::result::Result<Option<Vec<u8>>, ZeroStoreError> {
                self.0.get_bytes(key)
            }
            fn set_bytes(
                &self,
                key: String,
                value: Vec<u8>,
            ) -> std::result::Result<(), ZeroStoreError> {
                self.0.set_bytes(key, value)
            }
            fn delete_key(&self, key: String) -> std::result::Result<(), ZeroStoreError> {
                self.0.delete_key(key)
            }
        }

        let engine = ZeroStoreEngine::new(
            Box::new(KeychainAdapter(keychain.clone())),
            Some(DEFAULT_REMOTE_CONFIG_URL.to_string()),
        )
        .map_err(|e| format!("Failed initializing ZeroStoreEngine: {e}"))?;

        let anisette = Arc::new(
            AnisetteClient::new(
                keychain.clone(),
                Some(DEFAULT_REMOTE_CONFIG_URL.to_string()),
            )
            .map_err(|e| format!("Failed initializing AnisetteClient: {e}"))?,
        );

        Ok(Self {
            keychain,
            engine,
            anisette,
            relay: Arc::new(Mutex::new(None)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_keychain_store_roundtrips_and_deletes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DesktopKeychainStore::new(tmp.path().to_path_buf()).unwrap();
        assert_eq!(store.get_bytes("test.key".into()).unwrap(), None);
        store.set_bytes("test.key".into(), b"hello-adi".to_vec()).unwrap();
        assert_eq!(
            store.get_bytes("test.key".into()).unwrap().as_deref(),
            Some(&b"hello-adi"[..])
        );
        store.delete_key("test.key".into()).unwrap();
        assert_eq!(store.get_bytes("test.key".into()).unwrap(), None);
    }
}
