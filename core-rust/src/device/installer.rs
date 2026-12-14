use std::collections::BTreeMap;
use std::io::Cursor;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use idevice::afc::opcode::AfcFopenMode;
use idevice::afc::AfcClient;
use idevice::amfi::AmfiClient;
use idevice::house_arrest::HouseArrestClient;
use idevice::installation_proxy::InstallationProxyClient;
use idevice::lockdown::LockdownClient;
use idevice::misagent::MisagentClient;
use idevice::pairing_file::PairingFile;
use idevice::provider::{IdeviceProvider, TcpProvider};
use idevice::remote_pairing::{RemotePairingClient, RpPairingFile, RpPairingSocket};
use idevice::usbmuxd::{Connection as UsbmuxConnection, UsbmuxdAddr, UsbmuxdConnection};
use idevice::IdeviceService;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::error::{Result, ZeroStoreError};

pub const DEFAULT_LOOPBACK_ADDR: &str = "10.7.0.1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum PairingFormat {
    MobileDevicePairing,
    RemotePairing,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct PairingSummary {
    pub format: PairingFormat,
    pub host_id: String,
    pub udid: Option<String>,
    pub system_buid: Option<String>,
    pub wifi_mac: Option<String>,
    pub valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct DeviceDetails {
    pub udid: String,
    pub device_name: String,
    pub product_type: String,
    pub ios_version: String,
}

/// Stage-by-stage result of validating a lockdownd pairing record over the
/// local loopback route. Setup surfaces this so a failed install names the
/// broken link ("no route", "lockdownd silent", "cert rejected") instead of
/// handing back a raw `device socket io failed` string.
#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct PairingProbe {
    pub format_ok: bool,
    pub transport_ok: bool,
    pub lockdownd_ok: bool,
    pub session_ok: bool,
    pub udid_matches: bool,
    pub device_udid: Option<String>,
    pub device_name: Option<String>,
    pub ios_version: Option<String>,
    pub message: String,
}

impl PairingProbe {
    fn new() -> Self {
        Self {
            format_ok: false,
            transport_ok: false,
            lockdownd_ok: false,
            session_ok: false,
            udid_matches: false,
            device_udid: None,
            device_name: None,
            ios_version: None,
            message: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbmuxdHealthReport {
    pub reachable: bool,
    pub daemon_endpoint: String,
    pub device_count: u32,
    pub guidance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedDeviceInfo {
    pub udid: String,
    pub device_id: u32,
    pub connection_type: String,
    pub device_name: String,
    pub product_type: String,
    pub ios_version: String,
    pub paired: bool,
    pub developer_mode_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct InstalledAppInfo {
    pub bundle_id: String,
    pub name: String,
    pub version: String,
    pub profile_uuid: Option<String>,
    pub expires_at_epoch: Option<i64>,
    pub days_remaining: Option<i64>,
}

#[uniffi::export(callback_interface)]
pub trait InstallProgressCallback: Send + Sync {
    fn on_progress(&self, percent: u32, stage: String);
}

/// Validates and parses either a `.mobiledevicepairing` (lockdownd) or `.rppairing` (RemoteXPC)
/// pairing document.
pub fn inspect_pairing_bytes(bytes: &[u8]) -> Result<PairingSummary> {
    if let Ok(rp) = RpPairingFile::from_bytes(bytes) {
        return Ok(PairingSummary {
            format: PairingFormat::RemotePairing,
            host_id: rp.identifier().to_string(),
            udid: None,
            system_buid: None,
            wifi_mac: None,
            valid: true,
        });
    }

    if let Ok(pf) = PairingFile::from_bytes(bytes) {
        return Ok(PairingSummary {
            format: PairingFormat::MobileDevicePairing,
            host_id: pf.host_id,
            udid: pf.udid,
            system_buid: Some(pf.system_buid),
            wifi_mac: Some(pf.wifi_mac_address),
            valid: true,
        });
    }

    Err(ZeroStoreError::Pairing {
        message: "Unrecognized pairing file (expected .mobiledevicepairing or .rppairing plist)"
            .to_string(),
    })
}

fn build_tcp_provider(pairing_bytes: &[u8], loopback_ip: &str) -> Result<TcpProvider> {
    let addr: IpAddr = loopback_ip
        .parse()
        .map_err(|e| ZeroStoreError::InvalidInput {
            message: format!("Invalid loopback IP '{loopback_ip}': {e}"),
        })?;
    let pairing_file = PairingFile::from_bytes(pairing_bytes).map_err(|e| {
        ZeroStoreError::Pairing {
            message: format!("Failed parsing .mobiledevicepairing: {e}"),
        }
    })?;
    Ok(TcpProvider {
        addr,
        scope_id: None,
        pairing_file,
        label: "ZeroStoreLoopback".to_string(),
    })
}

/// Opens a lockdownd connection and performs the canonical `QueryType`
/// handshake. idevice's service-connect flow goes straight to
/// `GetValue`/`StartSession`, which usbmuxd-forwarded lockdownd accepts but
/// direct-TCP lockdownd (the `10.7.0.1` loopback route) may not. A device
/// error reply is consumed and framing stays in sync; a socket failure or
/// timeout falls back to a fresh connection with the legacy flow.
async fn lockdown_with_handshake(
    provider: &dyn IdeviceProvider,
) -> std::result::Result<LockdownClient, idevice::IdeviceError> {
    let mut lockdown = LockdownClient::connect(provider).await?;
    match tokio::time::timeout(Duration::from_secs(6), lockdown.idevice.get_type()).await {
        Ok(Ok(_)) => Ok(lockdown),
        Ok(Err(e)) if !matches!(e, idevice::IdeviceError::Socket(_)) => Ok(lockdown),
        _ => LockdownClient::connect(provider).await,
    }
}

/// `IdeviceService::connect` with the `QueryType` handshake (see above).
async fn connect_service_with_handshake<T: IdeviceService>(
    provider: &dyn IdeviceProvider,
) -> std::result::Result<T, idevice::IdeviceError> {
    let mut lockdown = lockdown_with_handshake(provider).await?;
    let legacy = lockdown
        .start_session(&provider.get_pairing_file().await?)
        .await?;
    let udid_value = match lockdown.get_value(Some("UniqueDeviceID"), None).await {
        Ok(v) => v.as_string().map(|s| s.to_string()),
        Err(_) => None,
    };
    let (port, ssl) = lockdown.start_service(T::service_name()).await?;
    let mut idevice_conn = provider.connect(port).await?;
    if ssl {
        idevice_conn
            .start_session(&provider.get_pairing_file().await?, legacy)
            .await?;
    }
    if let Some(udid) = udid_value {
        idevice_conn.set_udid(udid);
    }
    T::from_stream(idevice_conn).await
}

async fn connect_lockdown(provider: &TcpProvider) -> Result<LockdownClient> {
    let mut lockdown = lockdown_with_handshake(provider)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!(
                "Loopback lockdownd connect failed: {}",
                describe_idevice_error(&e)
            ),
        })?;
    let pairing_file = provider
        .get_pairing_file()
        .await
        .map_err(|e| ZeroStoreError::Pairing {
            message: e.to_string(),
        })?;
    lockdown
        .start_session(&pairing_file)
        .await
        .map_err(|e| ZeroStoreError::Pairing {
            message: format!(
                "Lockdownd start_session failed: {}",
                describe_idevice_error(&e)
            ),
        })?;
    Ok(lockdown)
}

/// Queries device identity & OS version over the local loopback VPN (`10.7.0.1` / `127.0.0.1`).
pub async fn query_device_details(
    pairing_bytes: &[u8],
    loopback_ip: &str,
) -> Result<DeviceDetails> {
    let provider = build_tcp_provider(pairing_bytes, loopback_ip)?;
    let mut lockdown = connect_lockdown(&provider).await?;

    let udid = lockdown
        .get_value(Some("UniqueDeviceID"), None)
        .await
        .ok()
        .and_then(|v| v.as_string().map(|s| s.to_string()))
        .or_else(|| provider.pairing_file.udid.clone())
        .unwrap_or_default();

    let device_name = lockdown
        .get_value(Some("DeviceName"), None)
        .await
        .ok()
        .and_then(|v| v.as_string().map(|s| s.to_string()))
        .unwrap_or_else(|| "iPhone".to_string());

    let product_type = lockdown
        .get_value(Some("ProductType"), None)
        .await
        .ok()
        .and_then(|v| v.as_string().map(|s| s.to_string()))
        .unwrap_or_else(|| "iPhone".to_string());

    let ios_version = lockdown
        .get_value(Some("ProductVersion"), None)
        .await
        .ok()
        .and_then(|v| v.as_string().map(|s| s.to_string()))
        .unwrap_or_else(|| "18.0".to_string());

    Ok(DeviceDetails {
        udid,
        device_name,
        product_type,
        ios_version,
    })
}

/// Human-readable idevice error. The `Socket` variant's Display is just
/// "device socket io failed", which hides the actual io error (reset, EOF,
/// timed out) that distinguishes a dead route from a rejected pairing.
fn describe_idevice_error(e: &idevice::IdeviceError) -> String {
    match e {
        idevice::IdeviceError::Socket(io_err) => format!("socket error: {io_err}"),
        _ => e.to_string(),
    }
}

/// Walks the loopback → lockdownd → TLS session → UDID chain and reports the
/// first broken link. Never throws: the probe itself is the diagnostic.
///
/// The stages deliberately mirror the proven install path (`connect_lockdown`):
/// idevice's `start_session` treats its internal pre-session
/// `GetValue(ProductVersion)` as optional (it ignores failure and proceeds to
/// `StartSession`), so the probe must not gate on that call either. The
/// pre-check runs on the same connection `StartSession` will use; a fresh
/// connection is opened only when the pre-check times out or dies at the
/// socket level, so a partial plist read cannot desync the session attempt.
pub async fn probe_pairing(pairing_bytes: &[u8], loopback_ip: &str) -> PairingProbe {
    let mut probe = PairingProbe::new();

    let pairing_file = match PairingFile::from_bytes(pairing_bytes) {
        Ok(pf) => pf,
        Err(_) => {
            probe.message = "This is not a .mobiledevicepairing record. .rppairing only covers \
                             wireless debugging — install and 7-day refresh need the USB record \
                             that ZeroLoader exports (Export Pairing → ZeroStore.mobiledevicepairing)."
                .to_string();
            return probe;
        }
    };
    probe.format_ok = true;

    let addr: IpAddr = match loopback_ip.trim().parse() {
        Ok(addr) => addr,
        Err(_) => {
            probe.message =
                format!("'{loopback_ip}' is not a valid loopback IP. Use 10.7.0.1 with LocalDevVPN.");
            return probe;
        }
    };
    let port = LockdownClient::LOCKDOWND_PORT;

    let make_provider = |label: &str| TcpProvider {
        addr,
        scope_id: None,
        pairing_file: pairing_file.clone(),
        label: label.to_string(),
    };

    // Transport: LockdownClient::connect is a plain TCP connect to the
    // lockdownd port (no handshake yet). One retry absorbs a VPN tunnel that
    // is still warming up.
    let provider_a = make_provider("ZeroStoreProbe");
    let mut lockdown_a = None;
    let mut connect_error = String::new();
    for attempt in 0..2 {
        match tokio::time::timeout(Duration::from_secs(8), LockdownClient::connect(&provider_a))
            .await
        {
            Ok(Ok(client)) => {
                lockdown_a = Some(client);
                break;
            }
            Ok(Err(e)) => connect_error = describe_idevice_error(&e),
            Err(_) => connect_error = "timed out after 8s".to_string(),
        }
        if attempt == 0 {
            tokio::time::sleep(Duration::from_millis(750)).await;
        }
    }
    let Some(mut lockdown_a) = lockdown_a else {
        probe.message = format!(
            "No route to {addr}:{port} — lockdownd TCP connect failed ({connect_error}). Turn on \
             LocalDevVPN (or StosVPN), wait until it shows Connected, then tap Test Pairing again."
        );
        return probe;
    };
    probe.transport_ok = true;

    // Canonical QueryType handshake first: direct-TCP lockdownd may expect
    // it before any GetValue/StartSession (see lockdown_with_handshake).
    let mut version: Option<String> = None;
    let mut pre_session_error: Option<String> = None;
    let mut needs_reconnect = false;
    match tokio::time::timeout(Duration::from_secs(6), lockdown_a.idevice.get_type()).await {
        Ok(Ok(_)) => probe.lockdownd_ok = true,
        Ok(Err(e)) => {
            needs_reconnect = matches!(e, idevice::IdeviceError::Socket(_));
            pre_session_error = Some(format!("QueryType: {}", describe_idevice_error(&e)));
        }
        Err(_) => {
            needs_reconnect = true;
            pre_session_error = Some("QueryType: timed out after 6s".to_string());
        }
    }

    if !needs_reconnect {
        match tokio::time::timeout(
            Duration::from_secs(10),
            lockdown_a.get_value(Some("ProductVersion"), None),
        )
        .await
        {
            Ok(Ok(value)) => match value.as_string() {
                Some(s) => {
                    probe.lockdownd_ok = true;
                    version = Some(s.to_string());
                }
                None => {
                    probe.lockdownd_ok = true;
                    pre_session_error = Some("ProductVersion was not a string".to_string());
                }
            },
            Ok(Err(e)) => {
                needs_reconnect = matches!(e, idevice::IdeviceError::Socket(_));
                let detail = format!("GetValue: {}", describe_idevice_error(&e));
                pre_session_error = Some(match pre_session_error.take() {
                    Some(prev) => format!("{prev}; {detail}"),
                    None => detail,
                });
            }
            Err(_) => {
                needs_reconnect = true;
                pre_session_error = Some(match pre_session_error.take() {
                    Some(prev) => format!("{prev}; GetValue: timed out after 10s"),
                    None => "GetValue: timed out after 10s".to_string(),
                });
            }
        }
    }

    // Session attempt. Reconnect only when the pre-check left the framing
    // unusable; otherwise reuse this connection like connect_lockdown does.
    let mut lockdown = if needs_reconnect {
        drop(lockdown_a);
        let provider_b = make_provider("ZeroStoreProbeSession");
        match tokio::time::timeout(Duration::from_secs(8), LockdownClient::connect(&provider_b))
            .await
        {
            Ok(Ok(mut client)) => {
                let _ = tokio::time::timeout(Duration::from_secs(6), client.idevice.get_type())
                    .await;
                client
            }
            Ok(Err(e)) => {
                probe.message = format!(
                    "{addr}:{port} answered the pre-check but the session connection failed ({}). \
                     Toggle LocalDevVPN off/on and tap Test Pairing again.",
                    describe_idevice_error(&e)
                );
                return probe;
            }
            Err(_) => {
                probe.message = format!(
                    "{addr}:{port} answered the pre-check but opening the session connection \
                     timed out. Toggle LocalDevVPN off/on and tap Test Pairing again."
                );
                return probe;
            }
        }
    } else {
        lockdown_a
    };

    match tokio::time::timeout(
        Duration::from_secs(15),
        lockdown.start_session(&pairing_file),
    )
    .await
    {
        Ok(Ok(_)) => {
            probe.session_ok = true;
            probe.lockdownd_ok = true;
        }
        Ok(Err(e)) => {
            let detail = describe_idevice_error(&e);
            probe.message = if probe.lockdownd_ok {
                format!(
                    "lockdownd answered its pre-check but StartSession/TLS failed ({detail}). The \
                     pairing certificate in this file is not trusted by this iPhone — re-run \
                     ZeroLoader → Bootstrap with the iPhone unlocked, tap Trust, then import the \
                     fresh ZeroStore.mobiledevicepairing here."
                )
            } else {
                format!(
                    "{addr}:{port} accepted TCP but lockdownd did not complete a session \
                     (pre-check: {}; StartSession: {detail}). Toggle LocalDevVPN off/on and tap \
                     Test Pairing again; if it persists, re-run ZeroLoader → Bootstrap and import \
                     the fresh record.",
                    pre_session_error.as_deref().unwrap_or("unknown error")
                )
            };
            return probe;
        }
        Err(_) => {
            probe.message = format!(
                "{addr}:{port} accepted TCP but StartSession timed out after 15s \
                 (pre-check: {}). Toggle LocalDevVPN off/on and tap Test Pairing again.",
                pre_session_error.as_deref().unwrap_or("unknown error")
            );
            return probe;
        }
    }

    probe.device_udid = lockdown
        .get_value(Some("UniqueDeviceID"), None)
        .await
        .ok()
        .and_then(|value| value.as_string().map(str::to_string));
    probe.device_name = lockdown
        .get_value(Some("DeviceName"), None)
        .await
        .ok()
        .and_then(|value| value.as_string().map(str::to_string));
    if version.is_none() {
        version = lockdown
            .get_value(Some("ProductVersion"), None)
            .await
            .ok()
            .and_then(|value| value.as_string().map(str::to_string));
    }
    probe.ios_version = version;

    probe.udid_matches = match (&pairing_file.udid, &probe.device_udid) {
        (Some(expected), Some(actual)) => expected.eq_ignore_ascii_case(actual),
        (None, _) => true,
        _ => false,
    };

    probe.message = if probe.udid_matches {
        format!(
            "Pairing verified: {} · iOS {}. Install and 7-day refresh are ready.",
            probe.device_name.as_deref().unwrap_or("iPhone"),
            probe.ios_version.as_deref().unwrap_or("?")
        )
    } else {
        format!(
            "This pairing record belongs to {}, but the iPhone reports {}. Re-export it from \
             ZeroLoader for this device.",
            pairing_file.udid.as_deref().unwrap_or("an unknown device"),
            probe.device_udid.as_deref().unwrap_or("an unknown UDID")
        )
    };
    probe
}

/// Lists sideloaded user applications and correlates their embedded provisioning profile
/// expiration dates via `misagent` + `installation_proxy`.
pub async fn list_installed_apps_with_expiry(
    pairing_bytes: &[u8],
    loopback_ip: &str,
) -> Result<Vec<InstalledAppInfo>> {
    let provider = build_tcp_provider(pairing_bytes, loopback_ip)?;

    let mut inst_client = connect_service_with_handshake::<InstallationProxyClient>(&provider)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("Failed connecting to installation_proxy: {e}"),
        })?;

    let user_apps = inst_client
        .get_apps(Some("User"), None)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("Failed querying installed apps: {e}"),
        })?;

    // Map AppID prefix / bundle ID suffix -> (UUID, ExpirationEpoch) via misagent
    let mut profile_expiry_by_bundle: BTreeMap<String, (String, i64)> = BTreeMap::new();
    if let Ok(mut misagent) = connect_service_with_handshake::<MisagentClient>(&provider).await {
        if let Ok(profiles) = misagent.copy_all().await {
            for raw_profile in profiles {
                if let Some((app_id, uuid, exp)) = parse_profile_summary(&raw_profile) {
                    profile_expiry_by_bundle.insert(app_id, (uuid, exp));
                }
            }
        }
    }

    let now = Utc::now().timestamp();
    let mut results = Vec::new();
    for (bundle_id, info_val) in user_apps {
        let Some(dict) = info_val.as_dictionary() else {
            continue;
        };
        let name = dict
            .get("CFBundleDisplayName")
            .or_else(|| dict.get("CFBundleName"))
            .and_then(|v| v.as_string())
            .unwrap_or(&bundle_id)
            .to_string();
        let version = dict
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string())
            .unwrap_or("1.0")
            .to_string();

        let matched_profile = profile_expiry_by_bundle.iter().find(|(app_id, _)| {
            app_id.ends_with(&format!(".{bundle_id}")) || app_id.as_str() == bundle_id
        });

        let (profile_uuid, expires_at_epoch, days_remaining) = match matched_profile {
            Some((_, (uuid, exp))) => {
                let days = ((*exp - now) as f64 / 86_400.0).ceil() as i64;
                (Some(uuid.clone()), Some(*exp), Some(days.max(0)))
            }
            None => (None, None, None),
        };

        results.push(InstalledAppInfo {
            bundle_id,
            name,
            version,
            profile_uuid,
            expires_at_epoch,
            days_remaining,
        });
    }

    results.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(results)
}

/// Uploads a signed `.ipa` via AFC (`PublicStaging/ZeroStore.ipa`) and installs it via
/// `installation_proxy` over the local loopback tunnel, reporting live progress percentages.
pub async fn install_ipa_over_loopback(
    pairing_bytes: &[u8],
    loopback_ip: &str,
    ipa_path: &Path,
    callback: Option<Arc<dyn InstallProgressCallback>>,
) -> Result<()> {
    let provider = build_tcp_provider(pairing_bytes, loopback_ip)?;
    upload_and_install_with_provider(&provider, ipa_path, callback).await
}

async fn upload_and_install_with_provider<P: IdeviceProvider>(
    provider: &P,
    ipa_path: &Path,
    callback: Option<Arc<dyn InstallProgressCallback>>,
) -> Result<()> {
    if !ipa_path.is_file() {
        return Err(ZeroStoreError::InvalidInput {
            message: format!("Signed IPA not found: {}", ipa_path.display()),
        });
    }

    if let Some(cb) = &callback {
        cb.on_progress(5, "Connecting to device services".to_string());
    }

    let mut afc = connect_service_with_handshake::<AfcClient>(provider)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("AFC connect failed: {e}"),
        })?;

    let _ = afc.mk_dir("PublicStaging").await;
    let staging_name = format!(
        "PublicStaging/{}",
        ipa_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ZeroStore.ipa")
    );

    if let Some(cb) = &callback {
        cb.on_progress(15, "Uploading signed IPA via AFC".to_string());
    }

    let ipa_bytes = tokio::fs::read(ipa_path).await?;
    let mut fd = afc
        .open(&staging_name, AfcFopenMode::WrOnly)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("AFC open failed for {staging_name}: {e}"),
        })?;

    fd.write_all(&ipa_bytes)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("AFC write failed: {e}"),
        })?;
    fd.close()
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("AFC close failed: {e}"),
        })?;

    if let Some(cb) = &callback {
        cb.on_progress(45, "Installing via installation_proxy".to_string());
    }

    let mut inst = connect_service_with_handshake::<InstallationProxyClient>(provider)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("InstallationProxy connect failed: {e}"),
        })?;

    inst.install_with_callback(
        staging_name,
        None,
        |(percent, cb_opt)| async move {
            if let Some(cb) = cb_opt {
                // Map installd 0..100 into overall 45..100
                let scaled = 45 + ((percent.min(100) * 55) / 100) as u32;
                cb.on_progress(scaled, format!("Installing app ({percent}%)"));
            }
        },
        callback.clone(),
    )
    .await
    .map_err(|e| ZeroStoreError::DeviceInstall {
        message: format!("installd failed: {e}"),
    })?;

    if let Some(cb) = &callback {
        cb.on_progress(100, "Installed successfully".to_string());
    }

    Ok(())
}

/// Checks `usbmuxd` / Apple Mobile Device Service availability and gives actionable recovery hints.
pub async fn check_usbmuxd_health() -> UsbmuxdHealthReport {
    let endpoint = default_usbmuxd_endpoint_description();
    match UsbmuxdConnection::default().await {
        Ok(mut conn) => match conn.get_devices().await {
            Ok(devs) => UsbmuxdHealthReport {
                reachable: true,
                daemon_endpoint: endpoint,
                device_count: devs.len() as u32,
                guidance: if devs.is_empty() {
                    "usbmuxd is running. Connect your iPhone via USB and tap 'Trust This Computer'.".to_string()
                } else {
                    format!("usbmuxd healthy ({} connected device(s)).", devs.len())
                },
            },
            Err(e) => UsbmuxdHealthReport {
                reachable: false,
                daemon_endpoint: endpoint,
                device_count: 0,
                guidance: usbmuxd_recovery_guidance(&e.to_string()),
            },
        },
        Err(e) => UsbmuxdHealthReport {
            reachable: false,
            daemon_endpoint: endpoint,
            device_count: 0,
            guidance: usbmuxd_recovery_guidance(&e.to_string()),
        },
    }
}

/// Lists USB & Wi-Fi iOS devices visible via `usbmuxd` along with Lockdown & Developer Mode info.
pub async fn list_connected_usbmux_devices() -> Result<Vec<ConnectedDeviceInfo>> {
    let mut conn = UsbmuxdConnection::default()
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: usbmuxd_recovery_guidance(&e.to_string()),
        })?;
    let devs = conn
        .get_devices()
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("Failed querying usbmuxd devices: {e}"),
        })?;

    let mut out = Vec::new();
    for dev in devs {
        let conn_label = match &dev.connection_type {
            UsbmuxConnection::Usb => "USB".to_string(),
            UsbmuxConnection::Network(ip) => format!("Wi-Fi ({ip})"),
            UsbmuxConnection::Unknown(s) => s.clone(),
        };

        let paired = conn.get_pair_record(&dev.udid).await.is_ok();
        let provider = dev.to_provider(UsbmuxdAddr::default(), "ZeroLoader");

        let mut device_name = "iOS Device".to_string();
        let mut product_type = "iPhone".to_string();
        let mut ios_version = "Unknown".to_string();
        let mut developer_mode_enabled = None;

        if let Ok(mut lockdown) = LockdownClient::connect(&provider).await {
            if let Ok(pf) = provider.get_pairing_file().await {
                let _ = lockdown.start_session(&pf).await;
            }
            if let Ok(v) = lockdown.get_value(Some("DeviceName"), None).await {
                if let Some(s) = v.as_string() {
                    device_name = s.to_string();
                }
            }
            if let Ok(v) = lockdown.get_value(Some("ProductType"), None).await {
                if let Some(s) = v.as_string() {
                    product_type = s.to_string();
                }
            }
            if let Ok(v) = lockdown.get_value(Some("ProductVersion"), None).await {
                if let Some(s) = v.as_string() {
                    ios_version = s.to_string();
                }
            }
            if let Ok(v) = lockdown
                .get_value(Some("DeveloperModeStatus"), Some("com.apple.security.mac.amfi"))
                .await
            {
                developer_mode_enabled = v.as_boolean();
            }
        }

        out.push(ConnectedDeviceInfo {
            udid: dev.udid,
            device_id: dev.device_id,
            connection_type: conn_label,
            device_name,
            product_type,
            ios_version,
            paired,
            developer_mode_enabled,
        });
    }
    Ok(out)
}

/// Returns a `usbmuxd` pairing record that this iPhone's lockdownd actually
/// accepts. The record cached by Apple's daemon can outlive a trust reset or a
/// device restore, and a stale record only fails later — on-device, inside the
/// TLS upgrade, as `device socket io failed`. So the cached record is verified
/// with a real lockdown session over USB first and re-paired when it fails.
pub async fn ensure_usb_pairing_bundle(udid: &str) -> Result<Vec<u8>> {
    let mut conn = UsbmuxdConnection::default()
        .await
        .map_err(|e| ZeroStoreError::Pairing {
            message: usbmuxd_recovery_guidance(&e.to_string()),
        })?;
    let dev = conn
        .get_device(udid)
        .await
        .map_err(|e| ZeroStoreError::Pairing {
            message: format!("Device '{udid}' not found on usbmuxd: {e}"),
        })?;

    let provider = dev.to_provider(UsbmuxdAddr::default(), "ZeroLoader");
    let pairing_file = match conn.get_pair_record(udid).await {
        Ok(pf) if verify_mobile_pairing(&provider, &pf).await => pf,
        _ => {
            let buid = conn
                .get_buid()
                .await
                .unwrap_or_else(|_| Uuid::new_v4().to_string().to_uppercase());
            let host_id = Uuid::new_v4().to_string().to_uppercase();
            let mut lockdown =
                LockdownClient::connect(&provider)
                    .await
                    .map_err(|e| ZeroStoreError::Pairing {
                        message: format!("Failed connecting to lockdownd for pairing: {e}"),
                    })?;
            let pf = lockdown
                .pair(host_id, buid, Some("ZeroLoader"))
                .await
                .map_err(|e| ZeroStoreError::Pairing {
                    message: format!("USB device pairing failed (tap Trust on iPhone): {e}"),
                })?;
            let serialized = pf
                .clone()
                .serialize()
                .map_err(|e| ZeroStoreError::Pairing {
                    message: format!("Failed serializing pairing file: {e}"),
                })?;
            let _ = conn.save_pair_record(udid, serialized).await;
            pf
        }
    };

    pairing_file
        .serialize()
        .map_err(|e| ZeroStoreError::Pairing {
            message: format!("Failed serializing .mobiledevicepairing: {e}"),
        })
}

/// True when the device accepts this pairing record for a real lockdown
/// session (the same TLS upgrade the phone performs on loopback).
async fn verify_mobile_pairing(
    provider: &impl IdeviceProvider,
    pairing_file: &PairingFile,
) -> bool {
    let Ok(mut lockdown) = LockdownClient::connect(provider).await else {
        return false;
    };
    tokio::time::timeout(Duration::from_secs(12), lockdown.start_session(pairing_file))
        .await
        .map(|result| result.is_ok())
        .unwrap_or(false)
}

pub async fn reveal_developer_mode_usbmux(udid: &str) -> Result<()> {
    let mut conn = UsbmuxdConnection::default()
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: usbmuxd_recovery_guidance(&e.to_string()),
        })?;
    let dev = conn
        .get_device(udid)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("Device '{udid}' not found on usbmuxd: {e}"),
        })?;
    let provider = dev.to_provider(UsbmuxdAddr::default(), "ZeroLoader");
    let mut amfi = AmfiClient::connect(&provider)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("Failed connecting to AMFI service: {e}"),
        })?;
    amfi.reveal_developer_mode_option_in_ui()
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("Failed revealing Developer Mode toggle: {e}"),
        })?;
    Ok(())
}

/// Installs a signed `.ipa` directly to a `usbmuxd`-connected device (USB or Wi-Fi).
pub async fn install_ipa_over_usbmux(
    udid: &str,
    ipa_path: &Path,
    callback: Option<Arc<dyn InstallProgressCallback>>,
) -> Result<()> {
    let mut conn = UsbmuxdConnection::default()
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: usbmuxd_recovery_guidance(&e.to_string()),
        })?;
    let dev = conn
        .get_device(udid)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("Device '{udid}' not found on usbmuxd: {e}"),
        })?;
    let provider = dev.to_provider(UsbmuxdAddr::default(), "ZeroLoader");
    upload_and_install_with_provider(&provider, ipa_path, callback).await
}

/// Pushes pairing files and the unified session bundle directly into an installed app's
/// `/Documents` directory using `com.apple.mobile.house_arrest` (`VendDocuments`).
pub async fn push_files_to_app_documents(
    udid: &str,
    app_bundle_id: &str,
    files: &[(&str, &[u8])],
) -> Result<()> {
    let mut conn = UsbmuxdConnection::default()
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: usbmuxd_recovery_guidance(&e.to_string()),
        })?;
    let dev = conn
        .get_device(udid)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("Device '{udid}' not found on usbmuxd: {e}"),
        })?;
    let provider = dev.to_provider(UsbmuxdAddr::default(), "ZeroLoader");
    let ha = HouseArrestClient::connect(&provider)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("HouseArrest connect failed for {app_bundle_id}: {e}"),
        })?;
    let mut afc = ha
        .vend_documents(app_bundle_id)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("HouseArrest VendDocuments failed for {app_bundle_id}: {e}"),
        })?;

    for (filename, content) in files {
        let remote_path = format!("/Documents/{filename}");
        let mut fd = afc
            .open(&remote_path, AfcFopenMode::WrOnly)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!("Failed opening {remote_path} via AFC: {e}"),
            })?;
        fd.write_all(content)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!("Failed writing {remote_path} via AFC: {e}"),
            })?;
        fd.close()
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!("Failed closing {remote_path} via AFC: {e}"),
            })?;
    }
    Ok(())
}

fn default_usbmuxd_endpoint_description() -> String {
    if cfg!(windows) {
        "127.0.0.1:27015 (Apple Mobile Device Service)".to_string()
    } else {
        "/var/run/usbmuxd".to_string()
    }
}

fn usbmuxd_recovery_guidance(raw_err: &str) -> String {
    if cfg!(windows) {
        format!(
            "usbmuxd unreachable ({raw_err}). Start 'Apple Mobile Device Service' (Run as Admin: `net start \"Apple Mobile Device Service\"`) or install Apple Devices / iTunes from Microsoft Store."
        )
    } else if cfg!(target_os = "linux") {
        format!(
            "usbmuxd unreachable ({raw_err}). Ensure `usbmuxd` is installed and running (`sudo systemctl start usbmuxd`)."
        )
    } else {
        format!(
            "usbmuxd unreachable ({raw_err}). Reconnect USB cable and tap 'Trust This Computer' on iPhone."
        )
    }
}

/// Performs iOS 27+ on-device 6-digit wireless debugging RemotePairing (`_remotepairing._tcp`)
/// over the loopback interface and returns serialized `.rppairing` plist bytes.
pub async fn pair_wireless_with_pin(
    host_ip: &str,
    port: u16,
    sending_host: &str,
    six_digit_pin: &str,
) -> Result<Vec<u8>> {
    let trimmed = six_digit_pin.trim();
    if trimmed.len() != 6 || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Err(ZeroStoreError::Pairing {
            message: "Wireless pairing PIN must be 6 ASCII digits".to_string(),
        });
    }

    let addr: IpAddr = host_ip.parse().map_err(|e| ZeroStoreError::InvalidInput {
        message: format!("Invalid pairing host IP '{host_ip}': {e}"),
    })?;
    let socket_addr = std::net::SocketAddr::new(addr, port);
    let stream = tokio::net::TcpStream::connect(socket_addr)
        .await
        .map_err(|e| ZeroStoreError::Pairing {
            message: format!("Failed connecting to RemotePairing service at {socket_addr}: {e}"),
        })?;

    let mut rp_file = RpPairingFile::generate(sending_host);
    let socket = RpPairingSocket::new(stream);
    let mut client = RemotePairingClient::new(socket, sending_host);
    let pin = trimmed.to_string();

    client
        .connect(&mut rp_file, || {
            let pin_clone = pin.clone();
            async move { pin_clone }
        })
        .await
        .map_err(|e| ZeroStoreError::Pairing {
            message: format!("iOS wireless RemotePairing failed: {e}"),
        })?;

    Ok(rp_file.to_bytes())
}

fn parse_profile_summary(profile_bytes: &[u8]) -> Option<(String, String, i64)> {
    let text = String::from_utf8_lossy(profile_bytes);
    let start = text.find("<?xml").or_else(|| text.find("<plist"))?;
    let end_rel = text[start..].find("</plist>")?;
    let plist_slice = &text[start..start + end_rel + "</plist>".len()];
    let dict = plist::Value::from_reader(Cursor::new(plist_slice.as_bytes()))
        .ok()?
        .into_dictionary()?;

    let uuid = dict.get("UUID")?.as_string()?.to_string();
    let app_id = dict
        .get("Entitlements")?
        .as_dictionary()?
        .get("application-identifier")?
        .as_string()?
        .to_string();

    let exp_date = dict.get("ExpirationDate")?.as_date()?;
    let system_time: std::time::SystemTime = exp_date.into();
    let dt: DateTime<Utc> = system_time.into();
    Some((app_id, uuid, dt.timestamp()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rppairing_and_rejects_invalid_bytes() {
        let rp = RpPairingFile::generate("ZeroStore-iPhone");
        let bytes = rp.to_bytes();
        let summary = inspect_pairing_bytes(&bytes).unwrap();
        assert_eq!(summary.format, PairingFormat::RemotePairing);
        assert!(summary.valid);

        assert!(inspect_pairing_bytes(b"not a plist").is_err());
    }

    #[tokio::test]
    async fn probe_names_the_missing_usb_record_without_touching_the_network() {
        let rp = RpPairingFile::generate("ZeroStore-iPhone");
        let probe = probe_pairing(&rp.to_bytes(), "10.7.0.1").await;
        assert!(!probe.format_ok);
        assert!(!probe.session_ok);
        assert!(probe.message.contains(".mobiledevicepairing"));
    }
}
