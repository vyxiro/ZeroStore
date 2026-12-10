use std::collections::BTreeMap;
use std::io::Cursor;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use idevice::afc::opcode::AfcFopenMode;
use idevice::afc::AfcClient;
use idevice::installation_proxy::InstallationProxyClient;
use idevice::lockdown::LockdownClient;
use idevice::misagent::MisagentClient;
use idevice::pairing_file::PairingFile;
use idevice::provider::{IdeviceProvider, TcpProvider};
use idevice::remote_pairing::{RemotePairingClient, RpPairingFile, RpPairingSocket};
use idevice::IdeviceService;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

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

async fn connect_lockdown(provider: &TcpProvider) -> Result<LockdownClient> {
    let mut lockdown = LockdownClient::connect(provider)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("Loopback lockdownd connect failed: {e}"),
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
            message: format!("Lockdownd start_session failed: {e}"),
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

/// Lists sideloaded user applications and correlates their embedded provisioning profile
/// expiration dates via `misagent` + `installation_proxy`.
pub async fn list_installed_apps_with_expiry(
    pairing_bytes: &[u8],
    loopback_ip: &str,
) -> Result<Vec<InstalledAppInfo>> {
    let provider = build_tcp_provider(pairing_bytes, loopback_ip)?;

    let mut inst_client = InstallationProxyClient::connect(&provider)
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
    if let Ok(mut misagent) = MisagentClient::connect(&provider).await {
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
    if !ipa_path.is_file() {
        return Err(ZeroStoreError::InvalidInput {
            message: format!("Signed IPA not found: {}", ipa_path.display()),
        });
    }

    if let Some(cb) = &callback {
        cb.on_progress(5, "Connecting to loopback tunnel".to_string());
    }

    let provider = build_tcp_provider(pairing_bytes, loopback_ip)?;
    let mut afc = AfcClient::connect(&provider)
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

    let mut inst = InstallationProxyClient::connect(&provider)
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
}
