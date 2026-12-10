uniffi::setup_scaffolding!();

pub mod auth;
pub mod developer;
pub mod device;
pub mod error;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use auth::anisette::{AnisetteClient, AnisetteNodeStatus, LocalAdiProvider};
use auth::grandslam::{AuthResult, GrandSlamClient, PendingTwoFactorSession};
use auth::keychain::{load_or_create_user_state, KeychainStore, UserAccountState, ACTIVE_APPLE_ID_KEY};
use developer::portal::{DeveloperPortalClient, DeveloperTeam, ProvisioningBundle};
use developer::signer::{inspect_ipa as signer_inspect_ipa, sign_and_repack_ipa, IpaMetadata, SignConfig};
use device::installer::{
    inspect_pairing_bytes as installer_inspect_pairing, install_ipa_over_loopback,
    list_installed_apps_with_expiry, pair_wireless_with_pin, query_device_details, DeviceDetails,
    InstallProgressCallback, InstalledAppInfo, PairingSummary,
};
use error::{Result, ZeroStoreError};

#[derive(uniffi::Object)]
pub struct ZeroStoreEngine {
    keychain: Arc<dyn KeychainStore>,
    anisette: Arc<AnisetteClient>,
    grandslam: Arc<GrandSlamClient>,
    portal: Arc<DeveloperPortalClient>,
    pending_2fa: RwLock<Option<PendingTwoFactorSession>>,
}

#[uniffi::export(async_runtime = "tokio")]
impl ZeroStoreEngine {
    #[uniffi::constructor]
    pub fn new(
        keychain: Box<dyn KeychainStore>,
        config_url: Option<String>,
    ) -> Result<Arc<Self>> {
        let kc: Arc<dyn KeychainStore> = Arc::from(keychain);
        let anisette = Arc::new(AnisetteClient::new(kc.clone(), config_url)?);
        let grandslam = Arc::new(GrandSlamClient::new(anisette.clone(), kc.clone())?);
        let portal = Arc::new(DeveloperPortalClient::new(anisette.clone(), kc.clone())?);
        Ok(Arc::new(Self {
            keychain: kc,
            anisette,
            grandslam,
            portal,
            pending_2fa: RwLock::new(None),
        }))
    }

    pub fn set_local_adi_provider(&self, provider: Option<Box<dyn LocalAdiProvider>>) {
        self.anisette
            .set_local_adi_provider(provider.map(Arc::from));
    }

    pub fn set_remote_config_url(&self, url: Option<String>) {
        self.anisette.set_config_url(url);
    }

    pub fn set_user_headers(&self, headers: HashMap<String, String>) {
        self.anisette
            .set_user_headers(headers.into_iter().collect());
    }

    pub async fn refresh_remote_config(&self) -> Result<String> {
        let cfg = self.anisette.refresh_remote_config().await?;
        Ok(serde_json::to_string(&cfg)?)
    }

    pub fn get_anisette_node_statuses(&self) -> Vec<AnisetteNodeStatus> {
        self.anisette.node_statuses()
    }

    pub async fn check_anisette_nodes_health(&self) -> Vec<AnisetteNodeStatus> {
        self.anisette.check_all_nodes_health().await
    }

    pub async fn sign_in(&self, apple_id: String, password: String) -> Result<AuthResult> {
        let (res, pending) = self.grandslam.authenticate(&apple_id, &password).await?;
        if let Ok(mut guard) = self.pending_2fa.write() {
            *guard = pending;
        }
        Ok(res)
    }

    pub async fn submit_two_factor_code(&self, code: String, is_sms: bool) -> Result<AuthResult> {
        let pending = self
            .pending_2fa
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| ZeroStoreError::InvalidInput {
                message: "No pending 2FA session".to_string(),
            })?;
        let res = self
            .grandslam
            .submit_two_factor_code(&pending, &code, is_sms)
            .await?;
        if let Ok(mut guard) = self.pending_2fa.write() {
            *guard = None;
        }
        Ok(res)
    }

    pub async fn request_sms_two_factor(&self) -> Result<()> {
        let pending = self
            .pending_2fa
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| ZeroStoreError::InvalidInput {
                message: "No pending 2FA session".to_string(),
            })?;
        self.grandslam.request_sms_code(&pending).await
    }

    /// One-tap session recovery: purges stale GS auth tokens while preserving `adi.pb`,
    /// device fingerprint, and cached 365-day development certificate + private key.
    pub fn repair_session(&self, apple_id: String) -> Result<bool> {
        let state = self.grandslam.repair_session(&apple_id)?;
        Ok(state.adi_pb.is_some())
    }

    pub fn get_active_apple_id(&self) -> Result<Option<String>> {
        let raw = self.keychain.get_bytes(ACTIVE_APPLE_ID_KEY.to_string())?;
        Ok(raw.and_then(|b| String::from_utf8(b).ok()))
    }

    pub fn has_valid_cached_session(&self, apple_id: String) -> Result<bool> {
        let state: UserAccountState =
            load_or_create_user_state(self.keychain.as_ref(), &apple_id)?;
        Ok(state.adsid.is_some()
            && state
                .gs_tokens
                .contains_key(auth::grandslam::GS_APP_XCODE))
    }

    pub async fn list_teams(&self, apple_id: String) -> Result<Vec<DeveloperTeam>> {
        self.portal.list_teams(&apple_id).await
    }

    pub async fn prepare_signing_bundle(
        &self,
        apple_id: String,
        team_id: String,
        udid: String,
        device_name: String,
        bundle_id: String,
        app_name: String,
    ) -> Result<ProvisioningBundle> {
        self.portal
            .prepare_signing_bundle(
                &apple_id,
                &team_id,
                &udid,
                &device_name,
                &bundle_id,
                &app_name,
            )
            .await
    }

    pub fn inspect_ipa(&self, ipa_path: String) -> Result<IpaMetadata> {
        signer_inspect_ipa(Path::new(&ipa_path))
    }

    pub fn sign_ipa(&self, config: SignConfig) -> Result<IpaMetadata> {
        sign_and_repack_ipa(&config)
    }

    pub fn inspect_pairing_file(&self, pairing_bytes: Vec<u8>) -> Result<PairingSummary> {
        installer_inspect_pairing(&pairing_bytes)
    }

    pub async fn query_device(
        &self,
        pairing_bytes: Vec<u8>,
        loopback_ip: String,
    ) -> Result<DeviceDetails> {
        query_device_details(&pairing_bytes, &loopback_ip).await
    }

    pub async fn list_installed_apps(
        &self,
        pairing_bytes: Vec<u8>,
        loopback_ip: String,
    ) -> Result<Vec<InstalledAppInfo>> {
        list_installed_apps_with_expiry(&pairing_bytes, &loopback_ip).await
    }

    pub async fn install_ipa(
        &self,
        pairing_bytes: Vec<u8>,
        loopback_ip: String,
        ipa_path: String,
        callback: Option<Box<dyn InstallProgressCallback>>,
    ) -> Result<()> {
        install_ipa_over_loopback(
            &pairing_bytes,
            &loopback_ip,
            Path::new(&ipa_path),
            callback.map(Arc::from),
        )
        .await
    }

    pub async fn pair_wireless_pin(
        &self,
        host_ip: String,
        port: u16,
        sending_host: String,
        six_digit_pin: String,
    ) -> Result<Vec<u8>> {
        pair_wireless_with_pin(&host_ip, port, &sending_host, &six_digit_pin).await
    }
}
