uniffi::setup_scaffolding!();

pub mod auth;
pub mod developer;
pub mod device;
pub mod error;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;

use auth::anisette::{AnisetteClient, AnisetteNodeStatus, LocalAdiProvider};
use auth::grandslam::{AuthResult, GrandSlamClient, PendingTwoFactorSession};
use auth::keychain::{
    clear_account_password as kc_clear_account_password,
    get_account_password as kc_get_account_password,
    list_saved_accounts as kc_list_saved_accounts,
    load_or_create_user_state,
    remove_saved_account as kc_remove_saved_account,
    save_account_password as kc_save_account_password,
    save_user_state,
    set_active_account as kc_set_active_account,
    ImportedP12Summary, ImportedSessionSummary, KeychainStore, SavedAccountInfo, CertStatus,
    UserAccountState, ZeroStoreSessionBundle, ACTIVE_APPLE_ID_KEY,
};
use developer::portal::{
    der_to_pem, parse_x509_serial_and_expiry, AppIdRecord, DeveloperPortalClient, DeveloperTeam,
    DevelopmentCertificateInfo, ExtensionTarget, ProvisioningBundle,
};
use developer::sign_plan::{
    build_sign_plan as build_sign_plan_core, find_sign_plan as find_sign_plan_store,
    upsert_sign_plan as persist_sign_plan, verify_signed_bundle as verify_signed_bundle_core,
    verify_signed_ipa as verify_signed_ipa_core, SignOverrides, SignPlan, VerifyReport,
};
use developer::signer::{
    inspect_ipa as signer_inspect_ipa, inspect_ipa_extensions as signer_inspect_ipa_extensions,
    sign_and_repack_ipa, sign_and_repack_ipa_with_extensions, IpaMetadata, NestedExtensionInfo,
    SignConfig,
};
use device::installer::{
    inspect_pairing_bytes as installer_inspect_pairing, install_ipa_over_loopback,
    list_installed_apps_with_expiry, pair_wireless_with_pin, probe_pairing, query_device_details,
    DeviceDetails, InstallProgressCallback, InstalledAppInfo, PairingProbe, PairingSummary,
};
use device::wireguard::{
    load_or_create_wireguard_keypair, WireGuardLoopbackServer, WireGuardProxyStatus,
};
use error::{Result, ZeroStoreError};

#[derive(uniffi::Object)]
pub struct ZeroStoreEngine {
    keychain: Arc<dyn KeychainStore>,
    anisette: Arc<AnisetteClient>,
    grandslam: Arc<GrandSlamClient>,
    portal: Arc<DeveloperPortalClient>,
    wireguard: WireGuardLoopbackServer,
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
        let portal = Arc::new(
            DeveloperPortalClient::new(anisette.clone(), kc.clone())?
                .with_grandslam(grandslam.clone()),
        );
        Ok(Arc::new(Self {
            keychain: kc,
            anisette,
            grandslam,
            portal,
            wireguard: WireGuardLoopbackServer::new(),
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
        self.submit_two_factor_code_for_phone(code, is_sms, None)
            .await
    }

    pub async fn submit_two_factor_code_for_phone(
        &self,
        code: String,
        is_sms: bool,
        phone_id: Option<u32>,
    ) -> Result<AuthResult> {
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
            .submit_two_factor_code(&pending, &code, is_sms, phone_id)
            .await?;
        if let Ok(mut guard) = self.pending_2fa.write() {
            *guard = None;
        }
        Ok(res)
    }

    pub async fn request_trusted_device_two_factor(&self) -> Result<()> {
        let pending = self
            .pending_2fa
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| ZeroStoreError::InvalidInput {
                message: "No pending 2FA session".to_string(),
            })?;
        self.grandslam.request_trusted_device_code(&pending).await
    }

    pub async fn request_sms_two_factor(&self) -> Result<()> {
        self.request_sms_two_factor_for_phone(None).await
    }

    pub async fn request_sms_two_factor_for_phone(&self, phone_id: Option<u32>) -> Result<()> {
        let pending = self
            .pending_2fa
            .read()
            .ok()
            .and_then(|g| g.clone())
            .ok_or_else(|| ZeroStoreError::InvalidInput {
                message: "No pending 2FA session".to_string(),
            })?;
        self.grandslam.request_sms_code(&pending, phone_id).await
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

    pub fn list_saved_accounts(&self) -> Result<Vec<SavedAccountInfo>> {
        kc_list_saved_accounts(self.keychain.as_ref())
    }

    pub fn switch_account(&self, apple_id: String) -> Result<SavedAccountInfo> {
        kc_set_active_account(self.keychain.as_ref(), &apple_id)
    }

    pub fn remove_saved_account(&self, apple_id: String) -> Result<()> {
        kc_remove_saved_account(self.keychain.as_ref(), &apple_id)
    }

    pub fn save_account_password(&self, apple_id: String, password: String) -> Result<()> {
        kc_save_account_password(self.keychain.as_ref(), &apple_id, &password)
    }

    pub fn get_account_password(&self, apple_id: String) -> Result<Option<String>> {
        kc_get_account_password(self.keychain.as_ref(), &apple_id)
    }

    pub fn clear_account_password(&self, apple_id: String) -> Result<()> {
        kc_clear_account_password(self.keychain.as_ref(), &apple_id)
    }

    pub fn has_valid_cached_session(&self, apple_id: String) -> Result<bool> {
        let state: UserAccountState =
            load_or_create_user_state(self.keychain.as_ref(), &apple_id)?;
        Ok(state.adsid.is_some()
            && state
                .gs_tokens
                .contains_key(auth::grandslam::GS_APP_XCODE))
    }

    async fn ensure_xcode_gs_token_if_available(&self, apple_id: &str) -> Result<()> {
        if let Ok(state) = load_or_create_user_state(self.keychain.as_ref(), apple_id) {
            if !state
                .gs_tokens
                .contains_key(auth::grandslam::GS_APP_XCODE)
                && state.adsid.is_some()
                && state.idms_token.is_some()
                && state.session_key.is_some()
                && state.gs_cookie.is_some()
            {
                self.grandslam
                    .ensure_app_token(apple_id, auth::grandslam::GS_APP_XCODE)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_teams(&self, apple_id: String) -> Result<Vec<DeveloperTeam>> {
        self.ensure_xcode_gs_token_if_available(&apple_id).await?;
        self.portal.list_teams(&apple_id).await
    }

    pub fn select_team(&self, apple_id: String, team_id: String) -> Result<()> {
        self.portal.select_team(&apple_id, &team_id)
    }

    /// Whether silent development-certificate rotation is unlocked for this
    /// account. Defaults to `false` (cert lock engaged).
    pub fn allow_cert_rotation(&self, apple_id: String) -> Result<bool> {
        let state = load_or_create_user_state(self.keychain.as_ref(), &apple_id)?;
        Ok(state.allow_cert_rotation)
    }

    /// Explicitly locks/unlocks development-certificate rotation. While locked,
    /// ZeroStore refuses to revoke certificates owned by other sideloading tools
    /// or mint a replacement over them.
    pub fn set_allow_cert_rotation(&self, apple_id: String, allow: bool) -> Result<()> {
        let mut state = load_or_create_user_state(self.keychain.as_ref(), &apple_id)?;
        state.allow_cert_rotation = allow;
        save_user_state(self.keychain.as_ref(), &state)
    }

    /// Read-only accessor for the cached development certificate's serial so
    /// UIs can show which identity is in use without touching the portal.
    pub fn cached_cert_serial(&self, apple_id: String) -> Result<Option<String>> {
        let state = load_or_create_user_state(self.keychain.as_ref(), &apple_id)?;
        Ok(state.cert_serial.clone().filter(|s| !s.is_empty()))
    }

    /// Per-account certificate pre-flight: cached cert for `apple_id` vs Apple's
    /// live certificates on `team_id`, with a verdict (`ready` / `mint` /
    /// `foreign` / `replace` / `stale` / `offline`). Never throws on portal
    /// failure — the verdict carries the outcome so UIs can warn *before*
    /// Bootstrap instead of surfacing a raw 7460 mid-install.
    pub async fn cert_status(&self, apple_id: String, team_id: String) -> Result<CertStatus> {
        let state = load_or_create_user_state(self.keychain.as_ref(), &apple_id)?;
        let live = match self
            .portal
            .list_development_certificates(&apple_id, &team_id)
            .await
        {
            Ok(certs) => Some(certs),
            Err(_) => {
                // Fall back to the session-hydrated list path once.
                match self.list_development_certificates(apple_id.clone(), team_id.clone()).await {
                    Ok(certs) => Some(certs),
                    Err(_) => None,
                }
            }
        };
        Ok(auth::keychain::build_cert_status(&state, &team_id, live))
    }

    /// Dry-run signing plan: inspects the `.ipa`, marks each nested extension
    /// keep/strip, and fails when the kept bundle count would exceed the free
    /// account's remaining weekly App IDs. No portal calls, no mutations.
    pub fn build_sign_plan(
        &self,
        ipa_path: String,
        overrides: Option<SignOverrides>,
        registered_app_ids: Vec<String>,
        remaining_app_ids: u32,
    ) -> Result<SignPlan> {
        build_sign_plan_core(
            Path::new(&ipa_path),
            overrides,
            &registered_app_ids,
            remaining_app_ids,
        )
    }

    /// Persists an accepted plan keyed by `(original_bundle_id, version)` so a
    /// later refresh can reuse the same decisions.
    pub fn accept_sign_plan(&self, plan: SignPlan) -> Result<()> {
        persist_sign_plan(self.keychain.as_ref(), plan);
        Ok(())
    }

    /// Looks up a previously accepted plan for refresh reuse.
    pub fn find_sign_plan(
        &self,
        original_bundle_id: String,
        version: String,
    ) -> Result<Option<SignPlan>> {
        Ok(find_sign_plan_store(
            self.keychain.as_ref(),
            &original_bundle_id,
            &version,
        ))
    }

    /// Post-sign verification of an unpacked `.app` directory before `installd`
    /// sees it: profile presence, application-identifier authorization,
    /// CodeResources sanity, and embedded certificate serial.
    pub fn verify_signed_bundle(
        &self,
        app_dir: String,
        expected_cert_serial: String,
    ) -> Result<VerifyReport> {
        Ok(verify_signed_bundle_core(
            Path::new(&app_dir),
            &expected_cert_serial,
        ))
    }

    /// [`Self::verify_signed_bundle`] over a signed `.ipa`, unpacking
    /// `Payload/*.app` (and every kept nested bundle) into a temp dir first.
    pub fn verify_signed_ipa(
        &self,
        ipa_path: String,
        expected_cert_serial: String,
    ) -> Result<VerifyReport> {
        verify_signed_ipa_core(Path::new(&ipa_path), &expected_cert_serial)
    }

    /// Adopts an existing development certificate + private key from a `.p12`
    /// (e.g. AltStore/SideStore's `<TEAMID>_certificate.p12`) instead of minting
    /// a new one. This is the "keep the other tool alive" path that clears
    /// `CertOwnedElsewhere` without revoking anything: once the cached serial
    /// matches Apple's live certificate, `ensure_development_certificate` reuses
    /// it and never reaches the rotation guard.
    pub fn import_signing_p12(
        &self,
        apple_id: String,
        p12_bytes: Vec<u8>,
        password: String,
        team_id: Option<String>,
    ) -> Result<ImportedP12Summary> {
        // Legacy PKCS#12 PBE (RC2/3DES) first, then PBES2 (AES/PBKDF2) for
        // OpenSSL-3-era exports like AltStore's `<TEAMID>_certificate.p12`.
        let extracted: Option<(Vec<u8>, Vec<u8>)> = p12::PFX::parse(&p12_bytes).ok().and_then(
            |parsed| {
                let certs = parsed.cert_bags(&password).ok()?;
                let keys = parsed.key_bags(&password).ok()?;
                Some((certs.first()?.clone(), keys.first()?.clone()))
            },
        );
        let (cert_der, key_der) = match extracted {
            Some(pair) => pair,
            None => developer::p12_pbes2::extract_cert_and_key(&p12_bytes, &password).ok_or_else(
                || ZeroStoreError::InvalidInput {
                    message: ".p12 unlock failed — wrong password, or an unsupported encryption cipher".to_string(),
                },
            )?,
        };

        let (serial, expiry_epoch) = parse_x509_serial_and_expiry(&cert_der).ok_or_else(|| {
            ZeroStoreError::InvalidInput {
                message: "Could not parse the certificate serial/expiry inside the .p12"
                    .to_string(),
            }
        })?;

        let resolved_team = team_id
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .or_else(|| cert_team_from_der(&cert_der));

        let cert_pem = der_to_pem("CERTIFICATE", &cert_der);
        let key_pem = der_to_pem("PRIVATE KEY", &key_der);

        let mut state = load_or_create_user_state(self.keychain.as_ref(), &apple_id)?;

        // Cross-account guard: never adopt a cert serial that another saved
        // account already owns — that is almost always a wrong-account import
        // (e.g. pushing your own .p12 into your friend's account).
        let serial_norm = auth::keychain::normalize_cert_serial(&serial);
        if let Ok(accounts) = kc_list_saved_accounts(self.keychain.as_ref()) {
            for other in &accounts {
                if auth::keychain::normalize_apple_id(&other.apple_id)
                    == auth::keychain::normalize_apple_id(&apple_id)
                {
                    continue;
                }
                if let Some(other_serial) = &other.cert_serial {
                    if auth::keychain::normalize_cert_serial(other_serial) == serial_norm
                        && !serial_norm.is_empty()
                    {
                        return Err(ZeroStoreError::InvalidInput {
                            message: format!(
                                "This .p12 (serial {serial}) already belongs to saved account {}. Import it while that account is active, or remove that account first.",
                                other.apple_id
                            ),
                        });
                    }
                }
            }
        }

        state.cached_cert_pem = Some(cert_pem);
        state.cached_key_pem = Some(key_pem);
        state.cert_serial = Some(serial.clone());
        state.cert_expiry_epoch = Some(expiry_epoch);
        if let Some(team) = &resolved_team {
            state.cert_team_id = Some(team.clone());
        }
        save_user_state(self.keychain.as_ref(), &state)?;

        Ok(ImportedP12Summary {
            serial,
            team_id: state.cert_team_id.clone().unwrap_or_default(),
            expiry_epoch,
        })
    }

    /// Exports the currently cached development certificate + private key as a
    /// password-protected `.p12` (LiveContainer JIT-less compatible). Never
    /// requests a new CSR or rotates anything.
    pub fn export_active_p12(&self, apple_id: String, password: String) -> Result<Vec<u8>> {
        if password.trim().is_empty() {
            return Err(ZeroStoreError::InvalidInput {
                message: "A non-empty password is required to export the signing certificate."
                    .to_string(),
            });
        }
        let state = load_or_create_user_state(self.keychain.as_ref(), &apple_id)?;
        let (Some(cert_pem), Some(key_pem)) = (&state.cached_cert_pem, &state.cached_key_pem)
        else {
            return Err(ZeroStoreError::InvalidInput {
                message: format!(
                    "No cached signing certificate for {apple_id}. Install an app once to mint one, then re-export."
                ),
            });
        };
        build_pkcs12_der_with_password(cert_pem, key_pem, &password).ok_or_else(|| {
            ZeroStoreError::Signing {
                message: "Failed to build PKCS#12 from the cached certificate and key".to_string(),
            }
        })
    }

    pub async fn list_development_certificates(
        &self,
        apple_id: String,
        team_id: String,
    ) -> Result<Vec<DevelopmentCertificateInfo>> {
        self.ensure_xcode_gs_token_if_available(&apple_id).await?;
        self.portal
            .list_development_certificates(&apple_id, &team_id)
            .await
    }

    pub async fn revoke_development_certificate(
        &self,
        apple_id: String,
        team_id: String,
        serial_number: String,
    ) -> Result<()> {
        self.ensure_xcode_gs_token_if_available(&apple_id).await?;
        self.portal
            .revoke_development_certificate(&apple_id, &team_id, &serial_number)
            .await
    }

    pub async fn list_app_ids(
        &self,
        apple_id: String,
        team_id: String,
    ) -> Result<Vec<AppIdRecord>> {
        self.ensure_xcode_gs_token_if_available(&apple_id).await?;
        self.portal.list_app_ids(&apple_id, &team_id).await
    }

    pub async fn delete_app_id(
        &self,
        apple_id: String,
        team_id: String,
        app_id_id: String,
    ) -> Result<()> {
        self.ensure_xcode_gs_token_if_available(&apple_id).await?;
        self.portal.delete_app_id(&apple_id, &team_id, &app_id_id).await
    }

    /// Exports a unified JSON session bundle containing `adi.pb`, `X-Mme-Device-Id`,
    /// 365-day `.p12` signing certificate + private key, and device pairing files.
    pub fn export_session_bundle(
        &self,
        apple_id: String,
        mobiledevicepairing_bytes: Option<Vec<u8>>,
        rppairing_bytes: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let state = load_or_create_user_state(self.keychain.as_ref(), &apple_id)?;
        let pkcs12_base64 = match (&state.cached_cert_pem, &state.cached_key_pem) {
            (Some(cert_pem), Some(key_pem)) => {
                build_pkcs12_der(cert_pem, key_pem).map(|der| B64.encode(der))
            }
            _ => None,
        };
        let bundle = ZeroStoreSessionBundle {
            version: 1,
            exported_at_epoch: Utc::now().timestamp(),
            apple_id: state.apple_id.clone(),
            account_state: state,
            pkcs12_base64,
            mobiledevicepairing_base64: mobiledevicepairing_bytes.map(|b| B64.encode(b)),
            rppairing_base64: rppairing_bytes.map(|b| B64.encode(b)),
        };
        Ok(serde_json::to_vec_pretty(&bundle)?)
    }

    /// Imports a unified ZeroStore session bundle exported from ZeroLoader (or another device),
    /// persisting `adi.pb`, `X-Mme-Device-Id`, cached 365-day certs, and tokens into Keychain.
    pub fn import_session_bundle(&self, bundle_bytes: Vec<u8>) -> Result<ImportedSessionSummary> {
        let bundle: ZeroStoreSessionBundle = serde_json::from_slice(&bundle_bytes)?;
        let state = bundle.account_state;
        let has_adi_pb = state.adi_pb.as_ref().map(|b| !b.is_empty()).unwrap_or(false);
        let has_cached_cert = state.cached_cert_pem.is_some() && state.cached_key_pem.is_some();
        let has_session_tokens = state.adsid.is_some() && !state.gs_tokens.is_empty();
        let selected_team_id = state.selected_team_id.clone();
        let apple_id = state.apple_id.clone();

        save_user_state(self.keychain.as_ref(), &state)?;

        let mobiledevicepairing_bytes = bundle
            .mobiledevicepairing_base64
            .as_deref()
            .and_then(|s| B64.decode(s).ok());
        let rppairing_bytes = bundle
            .rppairing_base64
            .as_deref()
            .and_then(|s| B64.decode(s).ok());

        Ok(ImportedSessionSummary {
            apple_id,
            has_adi_pb,
            has_cached_cert,
            has_session_tokens,
            selected_team_id,
            mobiledevicepairing_bytes,
            rppairing_bytes,
        })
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
        self.ensure_xcode_gs_token_if_available(&apple_id).await?;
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

    pub async fn prepare_extension_profiles(
        &self,
        apple_id: String,
        team_id: String,
        udid: String,
        device_name: String,
        extensions: Vec<ExtensionTarget>,
    ) -> Result<HashMap<String, Vec<u8>>> {
        self.ensure_xcode_gs_token_if_available(&apple_id).await?;
        let profiles = self
            .portal
            .prepare_extension_profiles(&apple_id, &team_id, &udid, &device_name, &extensions)
            .await?;
        Ok(profiles.into_iter().collect())
    }

    pub fn inspect_ipa(&self, ipa_path: String) -> Result<IpaMetadata> {
        signer_inspect_ipa(Path::new(&ipa_path))
    }

    pub fn inspect_ipa_extensions(
        &self,
        ipa_path: String,
        target_root_bundle_id: Option<String>,
    ) -> Result<Vec<NestedExtensionInfo>> {
        signer_inspect_ipa_extensions(Path::new(&ipa_path), target_root_bundle_id.as_deref())
    }

    pub fn sign_ipa(&self, config: SignConfig) -> Result<IpaMetadata> {
        sign_and_repack_ipa(&config)
    }

    pub fn sign_ipa_with_extensions(
        &self,
        config: SignConfig,
        extension_profiles: HashMap<String, Vec<u8>>,
    ) -> Result<IpaMetadata> {
        let map = extension_profiles.into_iter().collect();
        sign_and_repack_ipa_with_extensions(&config, &map)
    }

    pub fn inspect_pairing_file(&self, pairing_bytes: Vec<u8>) -> Result<PairingSummary> {
        installer_inspect_pairing(&pairing_bytes)
    }

    /// Returns a persistent WireGuard `.conf` profile (`10.7.0.2/24` -> `10.7.0.1/32` via
    /// `127.0.0.1:51820`) so any user worldwide can use the free **WireGuard** App Store app
    /// as a LocalDevVPN replacement.
    pub fn get_or_create_wireguard_config(&self) -> Result<String> {
        let kp = load_or_create_wireguard_keypair(self.keychain.as_ref())?;
        Ok(kp.to_client_config())
    }

    /// Starts the built-in pure-Rust WireGuard loopback reflector on `127.0.0.1:51820`.
    pub async fn start_wireguard_proxy(&self) -> Result<String> {
        let kp = load_or_create_wireguard_keypair(self.keychain.as_ref())?;
        self.wireguard.start(kp).await
    }

    pub fn stop_wireguard_proxy(&self) {
        self.wireguard.stop();
    }

    pub fn is_wireguard_proxy_running(&self) -> bool {
        self.wireguard.is_running()
    }

    pub fn get_wireguard_proxy_status(&self) -> WireGuardProxyStatus {
        self.wireguard.status()
    }

    pub async fn query_device(
        &self,
        pairing_bytes: Vec<u8>,
        loopback_ip: String,
    ) -> Result<DeviceDetails> {
        query_device_details(&pairing_bytes, &loopback_ip).await
    }

    /// Stage-by-stage pairing check for Setup. Non-throwing: the returned
    /// record carries the verdict and an actionable message.
    pub async fn probe_pairing(&self, pairing_bytes: Vec<u8>, loopback_ip: String) -> PairingProbe {
        probe_pairing(&pairing_bytes, &loopback_ip).await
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

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----BEGIN ") && !l.starts_with("-----END "))
        .collect();
    B64.decode(body).map_err(|e| ZeroStoreError::Signing {
        message: format!("Failed decoding PEM body: {e}"),
    })
}

/// Best-effort Apple team ID from the certificate subject OU (OID 2.5.4.11).
/// Apple development certs carry the 10-character team ID there.
fn cert_team_from_der(der: &[u8]) -> Option<String> {
    use x509_parser::prelude::*;
    let (_, cert) = parse_x509_certificate(der).ok()?;
    for rdn in cert.subject().iter_rdn() {
        for attr in rdn.iter() {
            if attr.attr_type().to_string() != "2.5.4.11" {
                continue;
            }
            if let Ok(value) = attr.attr_value().as_str() {
                let trimmed = value.trim();
                let is_team = trimmed.len() == 10
                    && trimmed
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
                if is_team {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

fn build_pkcs12_der(cert_pem: &str, key_pem: &str) -> Option<Vec<u8>> {
    build_pkcs12_der_with_password(cert_pem, key_pem, "zerostore")
}

/// Builds a PKCS#12 (`.p12`) DER from PEM cert + key using 3DES-CBC / SHA-1
/// PBE — the legacy encoding iOS `SecPKCS12Import` accepts reliably.
fn build_pkcs12_der_with_password(cert_pem: &str, key_pem: &str, password: &str) -> Option<Vec<u8>> {
    let cert_der = pem_to_der(cert_pem).ok()?;
    let key_der = pem_to_der(key_pem).ok()?;
    p12::PFX::new(&cert_der, &key_der, None, password, "ZeroStore").map(|pfx| pfx.to_der())
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth::keychain::MemoryKeychainStore;

    #[test]
    fn exports_and_imports_unified_session_bundle_with_p12() {
        let kc_src = Box::new(MemoryKeychainStore::new());
        let engine_src = ZeroStoreEngine::new(kc_src, None).unwrap();

        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["ZeroStore".into()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();

        let mut state = UserAccountState::new_isolated("bundle@example.com");
        state.adi_pb = Some(vec![9, 8, 7, 6]);
        state.adsid = Some("ADSID-BUNDLE".into());
        state
            .gs_tokens
            .insert(auth::grandslam::GS_APP_XCODE.into(), "TOK".into());
        state.cached_cert_pem = Some(cert.pem());
        state.cached_key_pem = Some(kp.serialize_pem());
        state.selected_team_id = Some("TEAMFREE".into());
        save_user_state(engine_src.keychain.as_ref(), &state).unwrap();

        let exported = engine_src
            .export_session_bundle(
                "bundle@example.com".into(),
                Some(b"<plist>mdp</plist>".to_vec()),
                Some(b"<plist>rp</plist>".to_vec()),
            )
            .unwrap();

        let parsed: ZeroStoreSessionBundle = serde_json::from_slice(&exported).unwrap();
        let p12_bytes = B64.decode(parsed.pkcs12_base64.unwrap()).unwrap();
        assert!(!p12_bytes.is_empty());
        assert!(p12::PFX::parse(&p12_bytes).is_ok());

        let kc_dst = Box::new(MemoryKeychainStore::new());
        let engine_dst = ZeroStoreEngine::new(kc_dst, None).unwrap();
        let summary = engine_dst.import_session_bundle(exported).unwrap();

        assert_eq!(summary.apple_id, "bundle@example.com");
        assert!(summary.has_adi_pb);
        assert!(summary.has_cached_cert);
        assert!(summary.has_session_tokens);
        assert_eq!(summary.selected_team_id.as_deref(), Some("TEAMFREE"));
        assert_eq!(
            summary.mobiledevicepairing_bytes.as_deref(),
            Some(&b"<plist>mdp</plist>"[..])
        );
        assert_eq!(
            summary.rppairing_bytes.as_deref(),
            Some(&b"<plist>rp</plist>"[..])
        );
        assert!(engine_dst
            .has_valid_cached_session("bundle@example.com".into())
            .unwrap());
    }

    /// Option 1 flow: the account has no cached cert (`cert=none`) and Apple
    /// lists a cert owned by another tool. Importing that tool's `.p12` adopts
    /// the serial + key so the reuse path fires instead of the rotation guard.
    #[tokio::test]
    async fn imports_existing_p12_and_clears_cert_none() {
        let engine = ZeroStoreEngine::new(Box::new(MemoryKeychainStore::new()), None).unwrap();

        // Simulate AltStore's certificate: OU carries the 10-char team ID.
        let kp = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["ZeroStore".into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationalUnitName, "TEAMALT123");
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2032, 1, 1);
        let cert = params.self_signed(&kp).unwrap();

        let p12_der = build_pkcs12_der_with_password(
            cert.pem().as_str(),
            kp.serialize_pem().as_str(),
            "zerostore",
        )
        .expect("p12 build");

        let summary = engine
            .import_signing_p12("alt@example.com".into(), p12_der, "zerostore".into(), None)
            .expect("import must succeed");
        assert!(!summary.serial.is_empty());
        assert_eq!(summary.team_id, "TEAMALT123");
        assert!(summary.expiry_epoch > Utc::now().timestamp());

        // cert=none -> cached serial, and a subsequent ensure call reuses the
        // imported identity instead of reaching the rotation guard.
        assert_eq!(
            engine
                .cached_cert_serial("alt@example.com".into())
                .unwrap()
                .as_deref(),
            Some(summary.serial.as_str())
        );
        let (_cert, reused) = engine
            .portal
            .ensure_development_certificate("alt@example.com", "TEAMALT123")
            .await
            .expect("reuse path must fire with the imported cert");
        assert!(reused, "imported cert must be reused, not rotated");
    }

    #[test]
    fn import_rejects_wrong_p12_password() {
        let engine = ZeroStoreEngine::new(Box::new(MemoryKeychainStore::new()), None).unwrap();
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["ZeroStore".into()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let p12_der = build_pkcs12_der_with_password(
            cert.pem().as_str(),
            kp.serialize_pem().as_str(),
            "right",
        )
        .unwrap();

        let err = engine
            .import_signing_p12("x@example.com".into(), p12_der, "wrong".into(), None)
            .expect_err("wrong password must fail");
        assert!(format!("{err}").contains("unlock failed"), "unexpected: {err}");
    }
}
