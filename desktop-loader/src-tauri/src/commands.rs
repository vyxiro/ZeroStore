use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;

use zerostore_core::auth::anisette::AnisetteNodeStatus;
use zerostore_core::auth::grandslam::AuthResult;
use zerostore_core::auth::keychain::{
    adi_pb_key, load_or_create_user_state, save_user_state, CertStatus, ImportedSessionSummary,
    KeychainStore, SavedAccountInfo, ZeroStoreSessionBundle,
};
use zerostore_core::developer::portal::{
    AppIdRecord, DeveloperTeam, DevelopmentCertificateInfo, ExtensionTarget,
};
use zerostore_core::developer::signer::{IpaMetadata, SignConfig};
use zerostore_core::device::installer::{
    check_usbmuxd_health, ensure_usb_pairing_bundle, ensure_usb_remote_pairing_bundle,
    install_ipa_over_usbmux, list_connected_usbmux_devices, push_files_to_app_documents,
    reveal_developer_mode_usbmux, ConnectedDeviceInfo, InstallProgressCallback, UsbmuxdHealthReport,
};

use crate::relay::{spawn_lan_relay, LanRelayStatus, RelayContext};
use crate::state::{DesktopAppState, RelayRuntime, DEFAULT_SOURCE_JSON_URL};

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticsPayload {
    pub os: String,
    pub usbmuxd: UsbmuxdHealthReport,
    pub default_source_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthSummaryPayload {
    pub active_apple_id: Option<String>,
    pub has_valid_session: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgressEventPayload {
    pub percent: u32,
    pub stage: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SigningIdentityExportPayload {
    pub bundle_path: String,
    pub p12_path: Option<String>,
    pub p12_password: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapResultPayload {
    pub signed_bundle_id: String,
    pub app_name: String,
    pub team_id: String,
    pub pushed_documents: Vec<String>,
    pub reused_cached_cert: bool,
}

struct TauriInstallProgress {
    app: AppHandle,
    event_name: &'static str,
}

impl InstallProgressCallback for TauriInstallProgress {
    fn on_progress(&self, percent: u32, stage: String) {
        let _ = self
            .app
            .emit(self.event_name, ProgressEventPayload { percent, stage });
    }
}

#[tauri::command]
pub async fn get_diagnostics() -> DiagnosticsPayload {
    DiagnosticsPayload {
        os: format!("{} ({})", env::consts::OS, env::consts::ARCH),
        usbmuxd: check_usbmuxd_health().await,
        default_source_url: DEFAULT_SOURCE_JSON_URL.to_string(),
    }
}

#[tauri::command]
pub async fn list_devices() -> Result<Vec<ConnectedDeviceInfo>, String> {
    list_connected_usbmux_devices().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn reveal_developer_mode(udid: String) -> Result<(), String> {
    reveal_developer_mode_usbmux(&udid)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_auth_state(state: State<'_, DesktopAppState>) -> Result<AuthSummaryPayload, String> {
    let active_apple_id = state.engine.get_active_apple_id().map_err(|e| e.to_string())?;
    let has_valid_session = match &active_apple_id {
        Some(id) => state
            .engine
            .has_valid_cached_session(id.clone())
            .unwrap_or(false),
        None => false,
    };
    Ok(AuthSummaryPayload {
        active_apple_id,
        has_valid_session,
    })
}

#[tauri::command]
pub async fn refresh_anisette_health(
    state: State<'_, DesktopAppState>,
) -> Result<Vec<AnisetteNodeStatus>, String> {
    let _ = state.engine.refresh_remote_config().await;
    Ok(state.engine.check_anisette_nodes_health().await)
}

#[tauri::command]
pub async fn sign_in(
    state: State<'_, DesktopAppState>,
    apple_id: String,
    password: String,
    save_password: Option<bool>,
) -> Result<AuthResult, String> {
    let result = state
        .engine
        .sign_in(apple_id.clone(), password.clone())
        .await
        .map_err(|e| e.to_string())?;
    if save_password.unwrap_or(false) {
        let _ = state.engine.save_account_password(apple_id, password);
    } else {
        let _ = state.engine.clear_account_password(apple_id);
    }
    Ok(result)
}

#[tauri::command]
pub fn list_saved_accounts(
    state: State<'_, DesktopAppState>,
) -> Result<Vec<SavedAccountInfo>, String> {
    state.engine.list_saved_accounts().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn switch_account(
    state: State<'_, DesktopAppState>,
    apple_id: String,
) -> Result<SavedAccountInfo, String> {
    state
        .engine
        .switch_account(apple_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn remove_saved_account(
    state: State<'_, DesktopAppState>,
    apple_id: String,
) -> Result<(), String> {
    state
        .engine
        .remove_saved_account(apple_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_saved_password(
    state: State<'_, DesktopAppState>,
    apple_id: String,
) -> Result<Option<String>, String> {
    state
        .engine
        .get_account_password(apple_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn request_trusted_device_2fa(state: State<'_, DesktopAppState>) -> Result<(), String> {
    state
        .engine
        .request_trusted_device_two_factor()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn request_sms_2fa(
    state: State<'_, DesktopAppState>,
    phone_id: Option<u32>,
) -> Result<(), String> {
    state
        .engine
        .request_sms_two_factor_for_phone(phone_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn submit_2fa(
    state: State<'_, DesktopAppState>,
    code: String,
    is_sms: bool,
    phone_id: Option<u32>,
) -> Result<AuthResult, String> {
    state
        .engine
        .submit_two_factor_code_for_phone(code, is_sms, phone_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn repair_session(state: State<'_, DesktopAppState>, apple_id: String) -> Result<bool, String> {
    state
        .engine
        .repair_session(apple_id)
        .map_err(|e| e.to_string())
}

/// Matches `nab138/iloader`'s `reset_anisette_state`: wipes `adi.pb`, rotates virtual
/// `device_id` + `local_user_id`, clears stale `-29004` / auth cooldowns, and resets
/// Anisette node health — while preserving the cached 365-day development certificate.
#[tauri::command]
pub fn reset_anisette_state(
    state: State<'_, DesktopAppState>,
    apple_id: Option<String>,
) -> Result<String, String> {
    let target_id = match apple_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(id) => Some(id),
        None => state.engine.get_active_apple_id().map_err(|e| e.to_string())?,
    };
    state.anisette.reset_node_health();
    if let Some(id) = target_id {
        let mut user = load_or_create_user_state(state.keychain.as_ref(), &id)
            .map_err(|e| e.to_string())?;
        user.rotate_anisette_identity();
        user.clear_auth_failures();
        let _ = state.keychain.delete_key(adi_pb_key(&user.apple_id));
        save_user_state(state.keychain.as_ref(), &user).map_err(|e| e.to_string())?;
        return Ok(user.device_id);
    }
    Ok(String::new())
}

#[tauri::command]
pub async fn list_teams(
    state: State<'_, DesktopAppState>,
    apple_id: String,
) -> Result<Vec<DeveloperTeam>, String> {
    state
        .engine
        .list_teams(apple_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn select_team(
    state: State<'_, DesktopAppState>,
    apple_id: String,
    team_id: String,
) -> Result<(), String> {
    state
        .engine
        .select_team(apple_id, team_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn inspect_ipa(state: State<'_, DesktopAppState>, ipa_path: String) -> Result<IpaMetadata, String> {
    state.engine.inspect_ipa(ipa_path).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sideload_ipa(
    app: AppHandle,
    state: State<'_, DesktopAppState>,
    apple_id: String,
    team_id: Option<String>,
    udid: String,
    ipa_path: String,
    custom_bundle_id: Option<String>,
    custom_display_name: Option<String>,
    tweak_paths: Vec<String>,
) -> Result<IpaMetadata, String> {
    emit_progress(&app, "sideload-progress", 5, "Inspecting IPA metadata...");
    let meta = state.engine.inspect_ipa(ipa_path.clone()).map_err(|e| e.to_string())?;
    let target_bundle_id = custom_bundle_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&meta.bundle_id)
        .to_string();

    emit_progress(&app, "sideload-progress", 15, "Resolving developer team...");
    let resolved_team = resolve_team_id(&app, &state, &apple_id, team_id).await?;
    let dev_name = resolve_device_name(&udid).await;

    emit_progress(
        &app,
        "sideload-progress",
        25,
        "Preparing provisioning profile & reconciling certificate...",
    );
    let display_name = custom_display_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&meta.app_name)
        .to_string();
    let mut target_bundle_id = target_bundle_id;
    let bundle = match state
        .engine
        .prepare_signing_bundle(
            apple_id.clone(),
            resolved_team.clone(),
            udid.clone(),
            dev_name.clone(),
            target_bundle_id.clone(),
            display_name.clone(),
        )
        .await
    {
        Ok(b) => b,
        Err(e) => {
            let msg = e.to_string();
            let lower = msg.to_ascii_lowercase();
            let is_9401 = msg.contains("9401")
                || lower.contains("not available")
                || lower.contains("identifier");
            let already_suffixed = target_bundle_id
                .to_ascii_lowercase()
                .ends_with(&format!(".{}", resolved_team.to_ascii_lowercase()));
            if is_9401 && custom_bundle_id.is_none() && !already_suffixed {
                let suffixed = format!(
                    "{}.{}",
                    target_bundle_id,
                    resolved_team.to_ascii_lowercase()
                );
                emit_progress(
                    &app,
                    "sideload-progress",
                    26,
                    &format!("Bundle ID {target_bundle_id} rejected (9401) — retrying as {suffixed}."),
                );
                target_bundle_id = suffixed;
                state
                    .engine
                    .prepare_signing_bundle(
                        apple_id.clone(),
                        resolved_team.clone(),
                        udid.clone(),
                        dev_name.clone(),
                        target_bundle_id.clone(),
                        display_name.clone(),
                    )
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                return Err(msg);
            }
        }
    };

    let ext_targets: Vec<ExtensionTarget> = state
        .engine
        .inspect_ipa_extensions(ipa_path.clone(), Some(target_bundle_id.clone()))
        .unwrap_or_default()
        .into_iter()
        .map(|ext| ExtensionTarget {
            bundle_id: ext.bundle_id,
            app_name: ext.display_name,
        })
        .collect();
    let ext_profiles = state
        .engine
        .prepare_extension_profiles(
            apple_id,
            resolved_team.clone(),
            udid.clone(),
            dev_name,
            ext_targets,
        )
        .await
        .map_err(|e| e.to_string())?;

    let signed_out = temp_ipa_path("signed");
    emit_progress(
        &app,
        "sideload-progress",
        40,
        "Rewriting extensions, injecting tweaks & code signing...",
    );
    let signed_meta = state
        .engine
        .sign_ipa_with_extensions(
            SignConfig {
                input_ipa_path: ipa_path,
                output_ipa_path: signed_out.to_string_lossy().into_owned(),
                custom_bundle_id: Some(target_bundle_id),
                custom_display_name,
                tweak_paths,
                mobileprovision_data: bundle.profile_data,
                cert_pem: bundle.cert_pem,
                key_pem: bundle.key_pem,
                team_id: Some(resolved_team),
            },
            ext_profiles,
        )
        .map_err(|e| e.to_string())?;

    let cb: Arc<dyn InstallProgressCallback> = Arc::new(TauriInstallProgress {
        app: app.clone(),
        event_name: "sideload-progress",
    });
    let res = install_ipa_over_usbmux(&udid, &signed_out, Some(cb)).await;
    let _ = fs::remove_file(&signed_out);
    res.map_err(|e| e.to_string())?;
    Ok(signed_meta)
}

#[tauri::command]
pub async fn bootstrap_zerostore(
    app: AppHandle,
    state: State<'_, DesktopAppState>,
    apple_id: String,
    team_id: Option<String>,
    udid: String,
    local_ipa_path: Option<String>,
    custom_bundle_id: Option<String>,
    source_url: Option<String>,
) -> Result<BootstrapResultPayload, String> {
    // Pre-flight: name the exact account this Bootstrap will use. The session
    // bundle is exported for `apple_id` (not whoever is active), and the cert
    // verdict below runs before any signing so a foreign-owned slot fails fast
    // with an actionable message instead of a raw 7460 mid-install.
    let saved_for_check = state
        .engine
        .list_saved_accounts()
        .map_err(|e| e.to_string())?;
    let target_norm = apple_id.trim().to_ascii_lowercase();
    let target_info = saved_for_check
        .iter()
        .find(|a| a.apple_id.trim().to_ascii_lowercase() == target_norm);
    emit_progress(
        &app,
        "bootstrap-progress",
        3,
        &format!(
            "Account check: {} ({})",
            apple_id,
            match target_info {
                Some(info) if info.has_cached_cert => format!(
                    "cert {} • rotation {}",
                    info.cert_serial.as_deref().unwrap_or("?"),
                    if info.allow_cert_rotation { "UNLOCKED" } else { "locked" }
                ),
                Some(_) => "no cached cert yet".to_string(),
                None => "new account".to_string(),
            }
        ),
    );

    emit_progress(&app, "bootstrap-progress", 5, "Resolving ZeroStore.ipa...");
    let (ipa_path, cleanup_downloaded) = match local_ipa_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(local) => (PathBuf::from(local), false),
        None => {
            let feed = source_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_SOURCE_JSON_URL);
            let downloaded = download_zerostore_from_source(feed).await?;
            (downloaded, true)
        }
    };

    emit_progress(
        &app,
        "bootstrap-progress",
        15,
        "Verifying USB pairing record (re-pairs if the iPhone no longer trusts it)...",
    );
    let mdp_bytes = ensure_usb_pairing_bundle(&udid)
        .await
        .map_err(|e| e.to_string())?;
    let rp_bytes = match ensure_usb_remote_pairing_bundle(&udid).await {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            emit_progress(
                &app,
                "bootstrap-progress",
                18,
                &format!("RemotePairing (.rppairing) skipped: {e}"),
            );
            None
        }
    };

    let meta = state
        .engine
        .inspect_ipa(ipa_path.to_string_lossy().into_owned())
        .map_err(|e| e.to_string())?;
    let explicit_bundle_id = custom_bundle_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut target_bundle_id = explicit_bundle_id
        .clone()
        .unwrap_or_else(|| meta.bundle_id.clone());

    emit_progress(&app, "bootstrap-progress", 25, "Selecting Personal Free Team & reconciling cert...");
    let resolved_team = resolve_team_id(&app, &state, &apple_id, team_id).await?;
    let dev_name = resolve_device_name(&udid).await;

    // Per-account bundle ID: the bare `dev.zerostore.app` is registered once
    // globally (another account's team owns it), so for any other team the
    // suffixed ID `dev.zerostore.app.<team>` is the only registrable choice.
    // Decide proactively from the live App ID list instead of failing with
    // 9401 first and retrying.
    if explicit_bundle_id.is_none()
        && !target_bundle_id
            .to_ascii_lowercase()
            .ends_with(&format!(".{}", resolved_team.to_ascii_lowercase()))
    {
        let existing = state
            .engine
            .list_app_ids(apple_id.clone(), resolved_team.clone())
            .await
            .unwrap_or_default();
        let bare_taken = existing.iter().any(|a| a.identifier == target_bundle_id);
        if bare_taken {
            let suffixed = format!("{}.{}", target_bundle_id, resolved_team.to_ascii_lowercase());
            emit_progress(
                &app,
                "bootstrap-progress",
                26,
                &format!("Bundle ID {target_bundle_id} is taken on this team — using {suffixed}."),
            );
            target_bundle_id = suffixed;
        }
    }

    // Cert pre-flight for this exact account/team. A foreign-owned slot with
    // cert lock ON is the classic "friend logged in, developer error" case:
    // stop here with the owner/serial named, before signing anything.
    match state.engine.cert_status(apple_id.clone(), resolved_team.clone()).await {
        Ok(status) => {
            emit_progress(
                &app,
                "bootstrap-progress",
                27,
                &format!("Certificate check [{}]: {}", status.verdict, status.message),
            );
            if status.verdict == "foreign" || status.verdict == "stale" {
                return Err(format!(
                    "Certificate blocked for {apple_id} on team {resolved_team}: {} \
                     Fix: in Account & Device → Certificate for Active Account, Import this \
                     account's .p12, or unlock Cert Rotation for this account only if you \
                     intend to replace the foreign cert.",
                    status.message
                ));
            }
        }
        Err(e) => {
            emit_progress(
                &app,
                "bootstrap-progress",
                27,
                &format!("Certificate check skipped ({e}) — continuing to signing bundle."),
            );
        }
    }

    let ipa_str = ipa_path.to_string_lossy().into_owned();
    let attempt_bundle = async |bid: String| -> Result<_, String> {
        let b = state
            .engine
            .prepare_signing_bundle(
                apple_id.clone(),
                resolved_team.clone(),
                udid.clone(),
                dev_name.clone(),
                bid.clone(),
                meta.app_name.clone(),
            )
            .await
            .map_err(|e| e.to_string())?;
        let exts: Vec<ExtensionTarget> = state
            .engine
            .inspect_ipa_extensions(ipa_str.clone(), Some(bid))
            .unwrap_or_default()
            .into_iter()
            .map(|ext| ExtensionTarget {
                bundle_id: ext.bundle_id,
                app_name: ext.display_name,
            })
            .collect();
        let ext_profiles = state
            .engine
            .prepare_extension_profiles(
                apple_id.clone(),
                resolved_team.clone(),
                udid.clone(),
                dev_name.clone(),
                exts,
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok((b, ext_profiles))
    };

    let (bundle, ext_profiles) = match attempt_bundle(target_bundle_id.clone()).await {
        Ok(pair) => pair,
        Err(err)
            if explicit_bundle_id.is_none()
                && (err.contains("9401")
                    || err.to_ascii_lowercase().contains("not available")
                    || err.to_ascii_lowercase().contains("identifier")) =>
        {
            let suffixed = format!("{}.{}", meta.bundle_id, resolved_team.to_ascii_lowercase());
            emit_progress(
                &app,
                "bootstrap-progress",
                28,
                &format!("Bundle ID {target_bundle_id} rejected (9401) — retrying as {suffixed}."),
            );
            target_bundle_id = suffixed;
            attempt_bundle(target_bundle_id.clone())
                .await?
        }
        Err(err) => return Err(err),
    };

    let signed_out = temp_ipa_path("zerostore-bootstrap");
    emit_progress(
        &app,
        "bootstrap-progress",
        40,
        "Signing ZeroStore.ipa (including TunnelExtension.appex)...",
    );
    let signed_meta = state
        .engine
        .sign_ipa_with_extensions(
            SignConfig {
                input_ipa_path: ipa_str,
                output_ipa_path: signed_out.to_string_lossy().into_owned(),
                custom_bundle_id: Some(target_bundle_id.clone()),
                custom_display_name: None,
                tweak_paths: vec![],
                mobileprovision_data: bundle.profile_data,
                cert_pem: bundle.cert_pem,
                key_pem: bundle.key_pem,
                team_id: Some(resolved_team.clone()),
            },
            ext_profiles,
        )
        .map_err(|e| e.to_string())?;

    let cb: Arc<dyn InstallProgressCallback> = Arc::new(TauriInstallProgress {
        app: app.clone(),
        event_name: "bootstrap-progress",
    });
    let install_res = install_ipa_over_usbmux(&udid, &signed_out, Some(cb)).await;
    let _ = fs::remove_file(&signed_out);
    if cleanup_downloaded {
        let _ = fs::remove_file(&ipa_path);
    }
    install_res.map_err(|e| e.to_string())?;

    emit_progress(
        &app,
        "bootstrap-progress",
        92,
        "Injecting the USB pairing record & unified adi.pb/.p12 session into ZeroStore Documents...",
    );
    let session_bundle = state
        .engine
        .export_session_bundle(apple_id, Some(mdp_bytes.clone()), rp_bytes.clone())
        .map_err(|e| e.to_string())?;

    let mut pushed_names = vec![
        "ZeroStore.mobiledevicepairing".to_string(),
        "zerostore-session.zsbundle".to_string(),
    ];
    let mut files_to_push: Vec<(&str, &[u8])> = vec![
        ("ZeroStore.mobiledevicepairing", &mdp_bytes),
        ("zerostore-session.zsbundle", &session_bundle),
    ];
    if let Some(rp) = rp_bytes.as_deref() {
        pushed_names.push("ZeroStore.rppairing".to_string());
        files_to_push.push(("ZeroStore.rppairing", rp));
    }
    push_files_to_app_documents(&udid, &signed_meta.bundle_id, &files_to_push)
        .await
        .map_err(|e| e.to_string())?;

    emit_progress(
        &app,
        "bootstrap-progress",
        100,
        "ZeroStore bootstrapped! Open ZeroStore on your iPhone (already paired & logged in).",
    );

    Ok(BootstrapResultPayload {
        signed_bundle_id: signed_meta.bundle_id,
        app_name: signed_meta.app_name,
        team_id: resolved_team,
        pushed_documents: pushed_names,
        reused_cached_cert: bundle.reused_cached_cert,
    })
}

#[tauri::command]
pub async fn list_certificates(
    state: State<'_, DesktopAppState>,
    apple_id: String,
    team_id: String,
) -> Result<Vec<DevelopmentCertificateInfo>, String> {
    state
        .engine
        .list_development_certificates(apple_id, team_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_cert_status(
    state: State<'_, DesktopAppState>,
    apple_id: String,
    team_id: String,
) -> Result<CertStatus, String> {
    state
        .engine
        .cert_status(apple_id, team_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_cert_lock(
    state: State<'_, DesktopAppState>,
    apple_id: String,
) -> Result<bool, String> {
    state
        .engine
        .allow_cert_rotation(apple_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_cert_lock(
    state: State<'_, DesktopAppState>,
    apple_id: String,
    allow_rotation: bool,
) -> Result<(), String> {
    state
        .engine
        .set_allow_cert_rotation(apple_id, allow_rotation)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn import_signing_p12(
    state: State<'_, DesktopAppState>,
    apple_id: String,
    p12_path: String,
    password: String,
    team_id: Option<String>,
) -> Result<zerostore_core::auth::keychain::ImportedP12Summary, String> {
    let bytes = fs::read(&p12_path).map_err(|e| e.to_string())?;
    state
        .engine
        .import_signing_p12(apple_id, bytes, password, team_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn revoke_certificate(
    state: State<'_, DesktopAppState>,
    apple_id: String,
    team_id: String,
    serial_number: String,
) -> Result<(), String> {
    state
        .engine
        .revoke_development_certificate(apple_id, team_id, serial_number)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn export_signing_identity(
    app: AppHandle,
    state: State<'_, DesktopAppState>,
    apple_id: String,
) -> Result<SigningIdentityExportPayload, String> {
    let bundle_bytes = state
        .engine
        .export_session_bundle(apple_id.clone(), None, None)
        .map_err(|e| e.to_string())?;
    let bundle: ZeroStoreSessionBundle =
        serde_json::from_slice(&bundle_bytes).map_err(|e| e.to_string())?;

    let download_dir = app.path().download_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&download_dir).map_err(|e| e.to_string())?;

    let safe_account: String = apple_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '@' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();

    let bundle_path = download_dir.join(format!("ZeroLoader-{safe_account}.zsbundle"));
    fs::write(&bundle_path, &bundle_bytes).map_err(|e| e.to_string())?;

    // Free Apple IDs only allow one active certificate, so handing out the private key
    // (rather than minting a new CSR in every tool) is what stops SideStore/Sideloadly
    // from revoking ZeroStore's identity.
    let mut p12_path = None;
    let mut p12_password = None;
    if let Some(encoded) = bundle.pkcs12_base64.as_deref() {
        let p12_bytes = B64.decode(encoded).map_err(|e| e.to_string())?;
        let path = download_dir.join(format!("ZeroLoader-{safe_account}.p12"));
        fs::write(&path, &p12_bytes).map_err(|e| e.to_string())?;
        p12_path = Some(path.to_string_lossy().into_owned());
        p12_password = Some("zerostore".to_string());
    }

    Ok(SigningIdentityExportPayload {
        bundle_path: bundle_path.to_string_lossy().into_owned(),
        p12_path,
        p12_password,
    })
}

#[tauri::command]
pub async fn import_signing_identity(
    state: State<'_, DesktopAppState>,
    path: String,
) -> Result<ImportedSessionSummary, String> {
    let bytes = fs::read(&path).map_err(|e| e.to_string())?;
    state
        .engine
        .import_session_bundle(bytes)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_app_ids(
    state: State<'_, DesktopAppState>,
    apple_id: String,
    team_id: String,
) -> Result<Vec<AppIdRecord>, String> {
    state
        .engine
        .list_app_ids(apple_id, team_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn delete_app_id(
    state: State<'_, DesktopAppState>,
    apple_id: String,
    team_id: String,
    app_id_id: String,
) -> Result<(), String> {
    state
        .engine
        .delete_app_id(apple_id, team_id, app_id_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn start_lan_relay(
    state: State<'_, DesktopAppState>,
    apple_id: Option<String>,
    udid: Option<String>,
) -> Result<LanRelayStatus, String> {
    let mut guard = state.relay.lock().await;
    if let Some(existing) = guard.as_ref() {
        return Ok(LanRelayStatus {
            running: true,
            bind_addr: existing.bind_addr.clone(),
            lan_url: existing.lan_url.clone(),
            apple_id: existing.apple_id.clone(),
            udid: existing.udid.clone(),
        });
    }

    let bind_addr = "0.0.0.0:6969".to_string();
    let advertised = format!("http://{}:6969", crate::relay::detect_lan_ipv4());
    let (lan_url, tx) = spawn_lan_relay(
        &bind_addr,
        RelayContext {
            keychain: state.keychain.clone(),
            anisette: state.anisette.clone(),
            engine: state.engine.clone(),
            apple_id: apple_id.clone(),
            udid: udid.clone(),
            lan_url: advertised,
        },
    )
    .await?;

    *guard = Some(RelayRuntime {
        bind_addr: bind_addr.clone(),
        lan_url: lan_url.clone(),
        apple_id: apple_id.clone(),
        udid: udid.clone(),
        shutdown_tx: Some(tx),
    });

    Ok(LanRelayStatus {
        running: true,
        bind_addr,
        lan_url,
        apple_id,
        udid,
    })
}

#[tauri::command]
pub async fn stop_lan_relay(state: State<'_, DesktopAppState>) -> Result<LanRelayStatus, String> {
    let mut guard = state.relay.lock().await;
    if let Some(mut runtime) = guard.take() {
        if let Some(tx) = runtime.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
    Ok(LanRelayStatus {
        running: false,
        bind_addr: "0.0.0.0:6969".to_string(),
        lan_url: String::new(),
        apple_id: None,
        udid: None,
    })
}

#[tauri::command]
pub async fn get_lan_relay_status(
    state: State<'_, DesktopAppState>,
) -> Result<LanRelayStatus, String> {
    let guard = state.relay.lock().await;
    Ok(match guard.as_ref() {
        Some(r) => LanRelayStatus {
            running: true,
            bind_addr: r.bind_addr.clone(),
            lan_url: r.lan_url.clone(),
            apple_id: r.apple_id.clone(),
            udid: r.udid.clone(),
        },
        None => LanRelayStatus {
            running: false,
            bind_addr: "0.0.0.0:6969".to_string(),
            lan_url: String::new(),
            apple_id: None,
            udid: None,
        },
    })
}

#[derive(Debug, Deserialize)]
struct SourceManifest {
    apps: Vec<SourceAppEntry>,
}

#[derive(Debug, Deserialize)]
struct SourceAppEntry {
    #[serde(rename = "bundleIdentifier")]
    bundle_identifier: String,
    versions: Vec<SourceVersionEntry>,
}

#[derive(Debug, Deserialize)]
struct SourceVersionEntry {
    #[serde(rename = "downloadURL")]
    download_url: String,
}

async fn download_zerostore_from_source(source_url: &str) -> Result<PathBuf, String> {
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let manifest: SourceManifest = http
        .get(source_url)
        .send()
        .await
        .map_err(|e| format!("Failed fetching source.json ({source_url}): {e}"))?
        .error_for_status()
        .map_err(|e| format!("source.json returned HTTP error: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Invalid source.json format: {e}"))?;

    let download_url = manifest
        .apps
        .iter()
        .find(|a| a.bundle_identifier == "dev.zerostore.app")
        .or_else(|| manifest.apps.first())
        .and_then(|a| a.versions.first())
        .map(|v| v.download_url.clone())
        .ok_or_else(|| "No ZeroStore downloadURL found in source.json".to_string())?;

    let bytes = http
        .get(&download_url)
        .send()
        .await
        .map_err(|e| format!("Failed downloading ZeroStore.ipa: {e}"))?
        .error_for_status()
        .map_err(|e| format!("ZeroStore.ipa download HTTP error: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("Failed reading ZeroStore.ipa bytes: {e}"))?;

    let out = temp_ipa_path("downloaded-zerostore");
    fs::write(&out, &bytes).map_err(|e| format!("Failed saving ZeroStore.ipa: {e}"))?;
    Ok(out)
}

async fn resolve_team_id(
    app: &AppHandle,
    state: &DesktopAppState,
    apple_id: &str,
    explicit: Option<String>,
) -> Result<String, String> {
    // Always validate against THIS account's live teams. The UI keeps a
    // single `selectedTeamId` variable across account switches, so a stale
    // team from the previous account (e.g. your own team while logged in as
    // your friend) would otherwise be sent to Apple -> error 3170.
    let teams = state
        .engine
        .list_teams(apple_id.to_string())
        .await
        .map_err(|e| e.to_string())?;
    if teams.is_empty() {
        return Err("No Apple Developer teams available for this Apple ID".to_string());
    }
    if let Some(tid) = explicit.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if teams.iter().any(|t| t.team_id == tid) {
            return Ok(tid.to_string());
        }
        let fallback = teams
            .first()
            .map(|t| t.team_id.clone())
            .unwrap_or_default();
        emit_progress(
            app,
            "bootstrap-progress",
            24,
            &format!(
                "Team {tid} does not belong to {apple_id} — using this account's team {fallback} instead."
            ),
        );
        return Ok(fallback);
    }
    Ok(teams
        .first()
        .map(|t| t.team_id.clone())
        .unwrap_or_default())
}

async fn resolve_device_name(udid: &str) -> String {
    list_connected_usbmux_devices()
        .await
        .ok()
        .and_then(|devs| devs.into_iter().find(|d| d.udid == udid))
        .map(|d| d.device_name)
        .unwrap_or_else(|| "iPhone".to_string())
}

fn temp_ipa_path(prefix: &str) -> PathBuf {
    env::temp_dir().join(format!("{prefix}-{}.ipa", Uuid::new_v4()))
}

fn emit_progress(app: &AppHandle, event: &str, percent: u32, stage: &str) {
    let _ = app.emit(
        event,
        ProgressEventPayload {
            percent,
            stage: stage.to_string(),
        },
    );
}
