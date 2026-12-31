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
use idevice::remote_pairing::{
    connect_tls_psk_tunnel_native, RemotePairingClient, RemotePairingLockdownService,
    RpPairingFile, RpPairingSocket,
};
use idevice::rsd::RsdHandshake;
use idevice::tcp::adapter::Adapter;
use idevice::tcp::handle::AdapterHandle;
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
    pub is_sideloaded: bool,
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

const MAX_LOCKDOWN_PLIST_BYTES: usize = 1024 * 1024;

/// Opens a lockdownd connection and performs the canonical `QueryType`
/// handshake. idevice's service-connect flow goes straight to
/// `GetValue`/`StartSession`, which usbmuxd-forwarded lockdownd accepts but
/// direct-TCP lockdownd (the `10.7.0.1` loopback route) may not. A device
/// error reply is consumed and framing stays in sync; a socket failure or
/// timeout falls back to a fresh connection without resending `QueryType`.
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

/// Sends a framed lockdownd `StartSession` plist directly and performs the TLS
/// upgrade, bypassing `idevice`'s internal pre-session `GetValue(ProductVersion)`
/// call (which ignores socket errors via `.ok()` and can leave the socket dead
/// or desynced before `StartSession` is even written).
async fn start_session_direct(
    lockdown: &mut LockdownClient,
    pairing_file: &PairingFile,
    label: &str,
) -> std::result::Result<(), idevice::IdeviceError> {
    let mut req = plist::Dictionary::new();
    req.insert("Label".into(), plist::Value::String(label.to_string()));
    req.insert(
        "Request".into(),
        plist::Value::String("StartSession".to_string()),
    );
    req.insert(
        "HostID".into(),
        plist::Value::String(pairing_file.host_id.clone()),
    );
    req.insert(
        "SystemBUID".into(),
        plist::Value::String(pairing_file.system_buid.clone()),
    );

    let mut xml = Vec::new();
    plist::Value::Dictionary(req).to_writer_xml(&mut xml)?;
    let len = (xml.len() as u32).to_be_bytes();
    let mut framed = Vec::with_capacity(4 + xml.len());
    framed.extend_from_slice(&len);
    framed.extend_from_slice(&xml);

    lockdown.idevice.send_raw(&framed).await?;

    let len_buf = lockdown.idevice.read_raw(4).await?;
    let resp_len = u32::from_be_bytes([len_buf[0], len_buf[1], len_buf[2], len_buf[3]]) as usize;
    if resp_len == 0 || resp_len > MAX_LOCKDOWN_PLIST_BYTES {
        return Err(idevice::IdeviceError::UnexpectedResponse(format!(
            "StartSession reply length out of range ({resp_len} bytes)"
        )));
    }
    let resp_bytes = lockdown.idevice.read_raw(resp_len).await?;
    let response: plist::Dictionary = plist::from_bytes(&resp_bytes)?;

    if let Some(err_val) = response.get("Error") {
        let err_str = match err_val {
            plist::Value::String(s) => s.clone(),
            plist::Value::Integer(i) => response
                .get("ErrorString")
                .and_then(|v| v.as_string())
                .map(str::to_string)
                .unwrap_or_else(|| i.to_string()),
            other => format!("{other:?}"),
        };
        let msg = match response.get("ErrorDescription").and_then(|v| v.as_string()) {
            Some(desc) => format!("{err_str} ({desc})"),
            None => err_str,
        };
        return Err(idevice::IdeviceError::UnknownErrorType(msg));
    }

    match response.get("EnableSessionSSL") {
        Some(plist::Value::Boolean(true)) => {}
        Some(plist::Value::Boolean(false)) => {
            return Err(idevice::IdeviceError::UnexpectedResponse(
                "EnableSessionSSL is false in StartSession response".into(),
            ));
        }
        _ => {
            return Err(idevice::IdeviceError::UnexpectedResponse(
                "missing EnableSessionSSL in StartSession response".into(),
            ));
        }
    }

    // Capture SessionID for parity with `LockdownClient::start_session`.
    lockdown.session_id = response
        .get("SessionID")
        .and_then(|v| v.as_string())
        .map(String::from);

    lockdown.idevice.start_session(pairing_file, false).await
}

fn should_retry_start_session_direct(e: &idevice::IdeviceError) -> bool {
    !matches!(
        e,
        idevice::IdeviceError::Rustls(_)
            | idevice::IdeviceError::PemParseFailed(_)
            | idevice::IdeviceError::TlsBuilderFailed(_)
            | idevice::IdeviceError::InvalidHostID
            | idevice::IdeviceError::PairingDialogResponsePending
            | idevice::IdeviceError::PasswordProtected
            | idevice::IdeviceError::UnknownErrorType(_)
    )
}

async fn start_lockdown_session_with_fallback(
    provider: &dyn IdeviceProvider,
    mut lockdown: LockdownClient,
    pairing_file: &PairingFile,
) -> std::result::Result<(LockdownClient, bool), idevice::IdeviceError> {
    match lockdown.start_session(pairing_file).await {
        Ok(legacy) => Ok((lockdown, legacy)),
        Err(e) if should_retry_start_session_direct(&e) => {
            drop(lockdown);
            let mut fresh = LockdownClient::connect(provider).await?;
            start_session_direct(&mut fresh, pairing_file, provider.label()).await?;
            Ok((fresh, false))
        }
        Err(e) => Err(e),
    }
}

/// Wraps a connected service client together with its lockdownd control
/// socket. idevice's stock `IdeviceService::connect` keeps the lockdown
/// client alive in its local scope for the whole call (it is dropped only
/// after `from_stream`, i.e. after the service socket exists) — but on the
/// direct-TCP loopback route dropping the control socket immediately after
/// `StartService` can make lockdownd tear down the just-started service
/// session, which surfaces as the peer closing the AFC TLS socket mid-write
/// (`unexpected_eof` without `close_notify`). Holding the lockdown client
/// next to the service client for the service's whole lifetime mirrors the
/// stock flow and avoids that teardown.
pub struct ServiceConnection<T> {
    client: T,
    _lockdown: Option<LockdownClient>,
}

impl<T> std::ops::Deref for ServiceConnection<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.client
    }
}

impl<T> std::ops::DerefMut for ServiceConnection<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.client
    }
}

/// `IdeviceService::connect` with the `QueryType` handshake and direct
/// `StartSession` fallback (see above). Errors include the exact sub-stage
/// (`lockdownd connect`, `start_session`, `start_service`, `service connect`,
/// `service TLS handshake`) and inner io/TLS/AFC cause.
async fn connect_service_with_handshake<T: IdeviceService>(
    provider: &dyn IdeviceProvider,
) -> std::result::Result<ServiceConnection<T>, idevice::IdeviceError> {
    let service_name = T::service_name();
    let lockdown = lockdown_with_handshake(provider).await.map_err(|e| {
        idevice::IdeviceError::UnexpectedResponse(format!(
            "connect({service_name}) lockdownd handshake failed: {}",
            describe_idevice_error(&e)
        ))
    })?;
    let pairing_file = provider.get_pairing_file().await.map_err(|e| {
        idevice::IdeviceError::UnexpectedResponse(format!(
            "connect({service_name}) load pairing file failed: {}",
            describe_idevice_error(&e)
        ))
    })?;
    let (mut lockdown, legacy) =
        start_lockdown_session_with_fallback(provider, lockdown, &pairing_file)
            .await
            .map_err(|e| {
                idevice::IdeviceError::UnexpectedResponse(format!(
                    "connect({service_name}) lockdownd StartSession failed: {}",
                    describe_idevice_error(&e)
                ))
            })?;
    let udid_value = match lockdown.get_value(Some("UniqueDeviceID"), None).await {
        Ok(v) => v.as_string().map(|s| s.to_string()),
        Err(_) => None,
    };
    let (port, ssl) = lockdown.start_service(service_name.as_ref()).await.map_err(|e| {
        idevice::IdeviceError::UnexpectedResponse(format!(
            "connect({service_name}) StartService failed: {}",
            describe_idevice_error(&e)
        ))
    })?;
    let mut idevice_conn = provider.connect(port).await.map_err(|e| {
        idevice::IdeviceError::UnexpectedResponse(format!(
            "connect({service_name}) service TCP connect (port {port}, ssl={ssl}) failed: {}",
            describe_idevice_error(&e)
        ))
    })?;
    if ssl {
        idevice_conn
            .start_session(&pairing_file, legacy)
            .await
            .map_err(|e| {
                idevice::IdeviceError::UnexpectedResponse(format!(
                    "connect({service_name}) service TLS handshake (port {port}, ssl=true) failed: {}",
                    describe_idevice_error(&e)
                ))
            })?;
    }
    if let Some(udid) = udid_value {
        idevice_conn.set_udid(udid);
    }
    let client = T::from_stream(idevice_conn).await.map_err(|e| {
        idevice::IdeviceError::UnexpectedResponse(format!(
            "connect({service_name}) service init (port {port}, ssl={ssl}) failed: {}",
            describe_idevice_error(&e)
        ))
    })?;
    Ok(ServiceConnection {
        client,
        // Keep the TLS lockdown session open alongside the service socket.
        _lockdown: Some(lockdown),
    })
}

async fn connect_lockdown(provider: &TcpProvider) -> Result<LockdownClient> {
    let lockdown = lockdown_with_handshake(provider)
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
    let (lockdown, _) =
        start_lockdown_session_with_fallback(provider, lockdown, &pairing_file)
            .await
            .map_err(|e| ZeroStoreError::Pairing {
                message: format!(
                    "Lockdownd start_session failed: {}",
                    describe_idevice_error(&e)
                ),
            })?;
    Ok(lockdown)
}

/// Parses `"host"` or `"host:port"` (for RemotePairing `_remotepairing._tcp`).
fn parse_loopback_endpoint(loopback_ip: &str) -> Result<(IpAddr, Option<u16>)> {
    let trimmed = loopback_ip.trim();
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Ok((sock.ip(), Some(sock.port())));
    }
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        return Ok((addr, None));
    }
    Err(ZeroStoreError::InvalidInput {
        message: format!(
            "Invalid loopback endpoint '{loopback_ip}' (expected IP like 10.7.0.1 or IP:port)"
        ),
    })
}

/// Opens a RemotePairing → TLS-PSK CDTunnel → jktcp → RSD session over the
/// local loopback route (bypasses legacy `lockdownd:62078`, which iOS 17.4–26+
/// can reset with `os error 54`).
async fn open_remote_pairing_rsd(
    pairing_bytes: &[u8],
    addr: IpAddr,
    port: u16,
) -> Result<(RsdHandshake, AdapterHandle, Option<String>)> {
    let mut rp_file = RpPairingFile::from_bytes(pairing_bytes).map_err(|e| {
        ZeroStoreError::Pairing {
            message: format!("Failed parsing .rppairing: {}", describe_idevice_error(&e)),
        }
    })?;
    let socket_addr = std::net::SocketAddr::new(addr, port);
    let stream = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::net::TcpStream::connect(socket_addr),
    )
    .await
    .map_err(|_| ZeroStoreError::DeviceInstall {
        message: format!("Timed out connecting to RemotePairing at {socket_addr}"),
    })?
    .map_err(|e| ZeroStoreError::DeviceInstall {
        message: format!("TCP connect to RemotePairing {socket_addr} failed: {e}"),
    })?;

    let mut rp_client = RemotePairingClient::new(RpPairingSocket::new(stream), "ZeroStore");
    tokio::time::timeout(Duration::from_secs(12), rp_client.attempt_pair_verify())
        .await
        .map_err(|_| ZeroStoreError::Pairing {
            message: "RemotePairing pair-verify timed out".to_string(),
        })?
        .map_err(|e| ZeroStoreError::Pairing {
            message: format!(
                "RemotePairing pair-verify failed: {}",
                describe_idevice_error(&e)
            ),
        })?;
    tokio::time::timeout(
        Duration::from_secs(12),
        rp_client.validate_pairing(&mut rp_file),
    )
    .await
    .map_err(|_| ZeroStoreError::Pairing {
        message: "RemotePairing validate_pairing timed out".to_string(),
    })?
    .map_err(|e| ZeroStoreError::Pairing {
        message: format!(
            "RemotePairing record rejected: {}",
            describe_idevice_error(&e)
        ),
    })?;

    let paired_udid = rp_client
        .paired_peer_device()
        .ok()
        .map(|d| d.remotepairing_udid.clone());

    let tunnel_port = tokio::time::timeout(Duration::from_secs(10), rp_client.create_tcp_listener())
        .await
        .map_err(|_| ZeroStoreError::DeviceInstall {
            message: "RemotePairing createListener timed out".to_string(),
        })?
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!(
                "RemotePairing createListener failed: {}",
                describe_idevice_error(&e)
            ),
        })?;

    let tunnel_addr = std::net::SocketAddr::new(addr, tunnel_port);
    let tunnel_stream = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::net::TcpStream::connect(tunnel_addr),
    )
    .await
    .map_err(|_| ZeroStoreError::DeviceInstall {
        message: format!("Timed out connecting to CDTunnel at {tunnel_addr}"),
    })?
    .map_err(|e| ZeroStoreError::DeviceInstall {
        message: format!("TCP connect to CDTunnel {tunnel_addr} failed: {e}"),
    })?;

    let cd_tunnel = tokio::time::timeout(
        Duration::from_secs(12),
        connect_tls_psk_tunnel_native(tunnel_stream, rp_client.encryption_key()),
    )
    .await
    .map_err(|_| ZeroStoreError::DeviceInstall {
        message: "CDTunnel TLS-PSK handshake timed out".to_string(),
    })?
    .map_err(|e| ZeroStoreError::DeviceInstall {
        message: format!(
            "CDTunnel TLS-PSK handshake failed: {}",
            describe_idevice_error(&e)
        ),
    })?;

    let our_ip: IpAddr = cd_tunnel
        .info
        .client_address
        .parse()
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!(
                "Invalid CDTunnel client address '{}': {e}",
                cd_tunnel.info.client_address
            ),
        })?;
    let their_ip: IpAddr = cd_tunnel
        .info
        .server_address
        .parse()
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!(
                "Invalid CDTunnel server address '{}': {e}",
                cd_tunnel.info.server_address
            ),
        })?;
    let rsd_port = cd_tunnel.info.server_rsd_port;
    let mtu = cd_tunnel.info.mtu as usize;
    let mut adapter = Adapter::new(Box::new(cd_tunnel.into_inner()), our_ip, their_ip);
    adapter.set_mss(mtu.saturating_sub(60));
    let mut handle = adapter.to_async_handle();

    let rsd_stream = tokio::time::timeout(Duration::from_secs(10), handle.connect(rsd_port))
        .await
        .map_err(|_| ZeroStoreError::DeviceInstall {
            message: format!("RSD connect (port {rsd_port}) timed out"),
        })?
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("RSD connect (port {rsd_port}) failed: {e}"),
        })?;

    let rsd = tokio::time::timeout(Duration::from_secs(12), RsdHandshake::new(rsd_stream))
        .await
        .map_err(|_| ZeroStoreError::DeviceInstall {
            message: "RSD handshake timed out".to_string(),
        })?
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("RSD handshake failed: {}", describe_idevice_error(&e)),
        })?;

    Ok((rsd, handle, paired_udid))
}

fn rsd_prop_str(rsd: &RsdHandshake, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| rsd.properties.get(*key).and_then(|v| v.as_string()))
        .map(str::to_string)
}

/// Queries device identity & OS version over the local loopback VPN (`10.7.0.1` / `127.0.0.1`).
/// Supports both `.mobiledevicepairing` (`lockdownd:62078`) and `.rppairing`
/// (`RemotePairing` + `CDTunnel` + `RSD` when passed as `"host:port"`).
pub async fn query_device_details(
    pairing_bytes: &[u8],
    loopback_ip: &str,
) -> Result<DeviceDetails> {
    if RpPairingFile::from_bytes(pairing_bytes).is_ok() {
        let (addr, port_opt) = parse_loopback_endpoint(loopback_ip)?;
        let port = port_opt.ok_or_else(|| ZeroStoreError::Pairing {
            message: "RemotePairing requires a discovered _remotepairing._tcp port (host:port)."
                .to_string(),
        })?;
        let (rsd, _handle, paired_udid) = open_remote_pairing_rsd(pairing_bytes, addr, port).await?;
        let udid = rsd_prop_str(&rsd, &["UniqueDeviceID"])
            .or(paired_udid)
            .unwrap_or_default();
        let device_name = rsd_prop_str(&rsd, &["UserAssignedDeviceName", "DeviceName"])
            .unwrap_or_else(|| "iPhone".to_string());
        let product_type =
            rsd_prop_str(&rsd, &["ProductType"]).unwrap_or_else(|| "iPhone".to_string());
        let ios_version = rsd_prop_str(&rsd, &["OSVersion", "ProductVersion"])
            .unwrap_or_else(|| "26.0".to_string());
        return Ok(DeviceDetails {
            udid,
            device_name,
            product_type,
            ios_version,
        });
    }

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

/// Human-readable idevice error. Several variants hide their inner source
/// behind generic Display strings (`device socket io failed`, `TLS error`,
/// `io on plist`), which obscures whether a route, plist, or cert failed.
fn describe_idevice_error(e: &idevice::IdeviceError) -> String {
    match e {
        idevice::IdeviceError::Socket(io_err) => format!("socket error: {io_err}"),
        idevice::IdeviceError::Rustls(tls_err) => format!("TLS error: {tls_err}"),
        idevice::IdeviceError::Plist(plist_err) => format!("plist error: {plist_err}"),
        idevice::IdeviceError::PemParseFailed(pem_err) => format!("PEM parse error: {pem_err}"),
        idevice::IdeviceError::TlsBuilderFailed(tls_err) => format!("TLS setup error: {tls_err}"),
        idevice::IdeviceError::Afc(afc_err) => {
            format!("AFC error ({afc_err:?}): {afc_err}")
        }
        idevice::IdeviceError::UnexpectedResponse(msg) => msg.clone(),
        _ => e.to_string(),
    }
}

/// Walks the loopback → lockdownd → TLS session → UDID chain and reports the
/// first broken link. Never throws: the probe itself is the diagnostic.
///
/// Mirrors the install path (`lockdown_with_handshake` +
/// `start_lockdown_session_with_fallback`) without any bare TCP pre-connect or
/// redundant pre-session `GetValue(ProductVersion)`. Uses a single connection
/// in the common case; reconnects cleanly (without resending `QueryType`) only
/// if the handshake socket dies or times out, and falls back to a direct
/// `StartSession` if `idevice`'s internal pre-session `GetValue` breaks the
/// session.
pub async fn probe_pairing(pairing_bytes: &[u8], loopback_ip: &str) -> PairingProbe {
    let mut probe = PairingProbe::new();

    if RpPairingFile::from_bytes(pairing_bytes).is_ok() {
        probe.format_ok = true;
        let (addr, port_opt) = match parse_loopback_endpoint(loopback_ip) {
            Ok(ep) => ep,
            Err(e) => {
                probe.message = e.to_string();
                return probe;
            }
        };
        let Some(port) = port_opt else {
            probe.message = "RemotePairing (.rppairing) needs the live _remotepairing._tcp port \
                             (Open Setup with LocalDevVPN connected to auto-discover it, or enter \
                             host:port)."
                .to_string();
            return probe;
        };
        match open_remote_pairing_rsd(pairing_bytes, addr, port).await {
            Ok((rsd, _handle, paired_udid)) => {
                probe.transport_ok = true;
                probe.lockdownd_ok = true;
                probe.session_ok = true;
                probe.udid_matches = true;
                probe.device_udid = rsd_prop_str(&rsd, &["UniqueDeviceID"]).or(paired_udid);
                probe.device_name = rsd_prop_str(&rsd, &["UserAssignedDeviceName", "DeviceName"]);
                probe.ios_version = rsd_prop_str(&rsd, &["OSVersion", "ProductVersion"]);
                probe.message = format!(
                    "RemotePairing verified: {} · iOS {} (CDTunnel + RSD ready).",
                    probe.device_name.as_deref().unwrap_or("iPhone"),
                    probe.ios_version.as_deref().unwrap_or("?")
                );
            }
            Err(e) => {
                let msg = e.to_string();
                if !msg.contains("TCP connect")
                    && !msg.contains("Timed out connecting to RemotePairing")
                {
                    probe.transport_ok = true;
                }
                if msg.contains("CDTunnel") || msg.contains("RSD") {
                    probe.lockdownd_ok = true;
                }
                probe.message = format!("RemotePairing ({addr}:{port}) failed: {msg}");
            }
        }
        return probe;
    }

    let pairing_file = match PairingFile::from_bytes(pairing_bytes) {
        Ok(pf) => pf,
        Err(_) => {
            probe.message =
                "Unrecognized pairing file (expected .mobiledevicepairing or .rppairing)."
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
    probe_pairing_addr(pairing_file, addr, port, probe).await
}

async fn probe_pairing_addr(
    pairing_file: PairingFile,
    addr: IpAddr,
    port: u16,
    mut probe: PairingProbe,
) -> PairingProbe {
    let connect_to_port = |label: &str| {
        let label = label.to_string();
        async move {
            let stream =
                tokio::net::TcpStream::connect(std::net::SocketAddr::new(addr, port)).await?;
            Ok::<LockdownClient, idevice::IdeviceError>(LockdownClient::new(
                idevice::Idevice::new(Box::new(stream), label),
            ))
        }
    };

    // Transport: plain TCP connect to lockdownd (no bare pre-connect elsewhere).
    // One retry absorbs a VPN tunnel that is still warming up.
    let mut lockdown_a = None;
    let mut connect_error = String::new();
    for attempt in 0..2 {
        match tokio::time::timeout(Duration::from_secs(8), connect_to_port("ZeroStoreProbe")).await {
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

    // Canonical QueryType handshake first (no redundant pre-session GetValue;
    // ProductVersion is read after TLS StartSession succeeds).
    let mut pre_session_error: Option<String> = None;
    let mut needs_reconnect = false;
    match tokio::time::timeout(Duration::from_secs(6), lockdown_a.idevice.get_type()).await {
        Ok(Ok(_)) => probe.lockdownd_ok = true,
        Ok(Err(e)) => {
            if matches!(e, idevice::IdeviceError::Socket(_)) {
                needs_reconnect = true;
            } else {
                // lockdownd answered with a valid plist error; framing is intact.
                probe.lockdownd_ok = true;
            }
            pre_session_error = Some(format!("QueryType: {}", describe_idevice_error(&e)));
        }
        Err(_) => {
            needs_reconnect = true;
            pre_session_error = Some("QueryType: timed out after 6s".to_string());
        }
    }

    // Reconnect only when QueryType broke the socket or timed out. Do NOT
    // resend QueryType on the fresh socket — mirror lockdown_with_handshake.
    let mut lockdown = if needs_reconnect {
        drop(lockdown_a);
        match tokio::time::timeout(
            Duration::from_secs(8),
            connect_to_port("ZeroStoreProbeSession"),
        )
        .await
        {
            Ok(Ok(client)) => client,
            Ok(Err(e)) => {
                probe.message = format!(
                    "{addr}:{port} accepted TCP but reopening the session connection failed ({}; \
                     {}). Toggle LocalDevVPN off/on and tap Test Pairing again.",
                    describe_idevice_error(&e),
                    pre_session_error.as_deref().unwrap_or("unknown error")
                );
                return probe;
            }
            Err(_) => {
                probe.message = format!(
                    "{addr}:{port} accepted TCP but reopening the session connection timed out ({}). \
                     Toggle LocalDevVPN off/on and tap Test Pairing again.",
                    pre_session_error.as_deref().unwrap_or("unknown error")
                );
                return probe;
            }
        }
    } else {
        lockdown_a
    };

    // Primary StartSession via idevice; on non-TLS failure retry directly
    // without idevice's hidden pre-session GetValue(ProductVersion).
    let session_result =
        tokio::time::timeout(Duration::from_secs(15), lockdown.start_session(&pairing_file)).await;

    let mut primary_error: Option<String> = None;
    let mut try_direct = false;
    match session_result {
        Ok(Ok(_)) => {
            probe.session_ok = true;
            probe.lockdownd_ok = true;
        }
        Ok(Err(e)) => {
            try_direct = should_retry_start_session_direct(&e);
            primary_error = Some(describe_idevice_error(&e));
        }
        Err(_) => {
            try_direct = true;
            primary_error = Some("timed out after 15s".to_string());
        }
    }

    if !probe.session_ok && try_direct {
        drop(lockdown);
        match tokio::time::timeout(
            Duration::from_secs(8),
            connect_to_port("ZeroStoreProbeDirect"),
        )
        .await
        {
            Ok(Ok(mut fresh)) => {
                match tokio::time::timeout(
                    Duration::from_secs(15),
                    start_session_direct(&mut fresh, &pairing_file, "ZeroStoreProbeDirect"),
                )
                .await
                {
                    Ok(Ok(())) => {
                        probe.lockdownd_ok = true;
                        probe.session_ok = true;
                        lockdown = fresh;
                    }
                    Ok(Err(e)) => {
                        if matches!(
                            e,
                            idevice::IdeviceError::Rustls(_)
                                | idevice::IdeviceError::PemParseFailed(_)
                                | idevice::IdeviceError::TlsBuilderFailed(_)
                                | idevice::IdeviceError::UnknownErrorType(_)
                        ) {
                            probe.lockdownd_ok = true;
                        }
                        let direct_detail = describe_idevice_error(&e);
                        let primary_detail = primary_error.as_deref().unwrap_or("unknown error");
                        probe.message = if probe.lockdownd_ok {
                            format!(
                                "lockdownd answered but StartSession/TLS failed (direct: {direct_detail}; \
                                 standard: {primary_detail}). Re-run ZeroLoader → Bootstrap with \
                                 the iPhone unlocked, tap Trust, then import the fresh \
                                 ZeroStore.mobiledevicepairing here."
                            )
                        } else if pre_session_error
                            .as_deref()
                            .is_some_and(|s| s.contains("os error 54") || s.contains("Connection reset"))
                            && direct_detail.contains("os error 54")
                        {
                            format!(
                                "{addr}:{port} accepted TCP but immediately reset both QueryType \
                                 and StartSession (TCP RST / os error 54) before any pairing \
                                 certificate was sent (pre-check: {}; standard: {primary_detail}; \
                                 direct: {direct_detail}). Re-importing .mobiledevicepairing alone \
                                 won't fix this: keep Wi-Fi on, disable DNS blockers/other VPNs, \
                                 toggle LocalDevVPN off/on (verify its target IP matches {addr}), \
                                 and reboot the iPhone if it persists.",
                                pre_session_error.as_deref().unwrap_or("none")
                            )
                        } else {
                            format!(
                                "{addr}:{port} accepted TCP but lockdownd did not complete a session \
                                 (pre-check: {}; standard: {primary_detail}; direct: {direct_detail}). \
                                 Toggle LocalDevVPN off/on and tap Test Pairing again; if it \
                                 persists, re-run ZeroLoader → Bootstrap and import the fresh record.",
                                pre_session_error.as_deref().unwrap_or("none")
                            )
                        };
                        return probe;
                    }
                    Err(_) => {
                        probe.message = format!(
                            "{addr}:{port} accepted TCP but StartSession timed out \
                             (pre-check: {}; standard: {}; direct: timed out after 15s). Toggle \
                             LocalDevVPN off/on and tap Test Pairing again.",
                            pre_session_error.as_deref().unwrap_or("none"),
                            primary_error.as_deref().unwrap_or("unknown error")
                        );
                        return probe;
                    }
                }
            }
            Ok(Err(e)) => {
                probe.message = format!(
                    "{addr}:{port} accepted TCP but StartSession failed ({}) and direct retry \
                     could not connect ({}). Toggle LocalDevVPN off/on and tap Test Pairing again.",
                    primary_error.as_deref().unwrap_or("unknown error"),
                    describe_idevice_error(&e)
                );
                return probe;
            }
            Err(_) => {
                probe.message = format!(
                    "{addr}:{port} accepted TCP but StartSession failed ({}) and direct retry \
                     connect timed out. Toggle LocalDevVPN off/on and tap Test Pairing again.",
                    primary_error.as_deref().unwrap_or("unknown error")
                );
                return probe;
            }
        }
    } else if !probe.session_ok {
        let detail = primary_error.as_deref().unwrap_or("unknown error");
        probe.message = if probe.lockdownd_ok {
            format!(
                "lockdownd answered but StartSession/TLS failed ({detail}). The pairing \
                 certificate in this file is not trusted by this iPhone — re-run ZeroLoader → \
                 Bootstrap with the iPhone unlocked, tap Trust, then import the fresh \
                 ZeroStore.mobiledevicepairing here."
            )
        } else {
            format!(
                "{addr}:{port} accepted TCP but lockdownd did not complete a session \
                 (pre-check: {}; StartSession: {detail}). Toggle LocalDevVPN off/on and tap Test \
                 Pairing again; if it persists, re-run ZeroLoader → Bootstrap and import the fresh \
                 record.",
                pre_session_error.as_deref().unwrap_or("unknown error")
            )
        };
        return probe;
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
    probe.ios_version = lockdown
        .get_value(Some("ProductVersion"), None)
        .await
        .ok()
        .and_then(|value| value.as_string().map(str::to_string));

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
    let (user_apps, profile_expiry_by_bundle) = if RpPairingFile::from_bytes(pairing_bytes).is_ok()
    {
        let (addr, port_opt) = parse_loopback_endpoint(loopback_ip)?;
        let port = port_opt.ok_or_else(|| ZeroStoreError::Pairing {
            message: "RemotePairing requires a discovered _remotepairing._tcp port (host:port)."
                .to_string(),
        })?;
        let (mut rsd, mut handle, _) = open_remote_pairing_rsd(pairing_bytes, addr, port).await?;
        let mut inst_client = rsd
            .connect::<InstallationProxyClient>(&mut handle)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!(
                    "Failed connecting to RSD installation_proxy: {}",
                    describe_idevice_error(&e)
                ),
            })?;
        let mut apps = inst_client
            .get_apps(Some("User"), None)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!("Failed querying installed apps: {}", describe_idevice_error(&e)),
            })?;
        if apps.is_empty() {
            if let Ok(extra) = inst_client.get_apps(Some("Any"), None).await {
                for (bid, info) in extra {
                    apps.entry(bid).or_insert(info);
                }
            }
        }
        let mut profiles_map: BTreeMap<String, (String, i64)> = BTreeMap::new();
        match rsd.connect::<MisagentClient>(&mut handle).await {
            Ok(mut misagent) => match misagent.copy_all().await {
                Ok(profiles) => {
                    for raw_profile in profiles {
                        insert_newest_profile(&mut profiles_map, &raw_profile);
                    }
                }
                Err(e) => {
                    tracing::warn!("RSD misagent copy_all failed: {}", describe_idevice_error(&e));
                }
            },
            Err(e) => {
                tracing::warn!("RSD misagent connect failed: {}", describe_idevice_error(&e));
            }
        }
        (apps, profiles_map)
    } else {
        let provider = build_tcp_provider(pairing_bytes, loopback_ip)?;

        let mut inst_client = connect_service_with_handshake::<InstallationProxyClient>(&provider)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!(
                    "Failed connecting to installation_proxy: {}",
                    describe_idevice_error(&e)
                ),
            })?;

        let mut apps = inst_client
            .get_apps(Some("User"), None)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!("Failed querying installed apps: {}", describe_idevice_error(&e)),
            })?;
        if apps.is_empty() {
            if let Ok(extra) = inst_client.get_apps(Some("Any"), None).await {
                for (bid, info) in extra {
                    apps.entry(bid).or_insert(info);
                }
            }
        }

        // Map AppID (lowercased) -> newest (UUID, ExpirationEpoch) via misagent.
        let mut profiles_map: BTreeMap<String, (String, i64)> = BTreeMap::new();
        match connect_service_with_handshake::<MisagentClient>(&provider).await {
            Ok(mut misagent) => match misagent.copy_all().await {
                Ok(profiles) => {
                    for raw_profile in profiles {
                        insert_newest_profile(&mut profiles_map, &raw_profile);
                    }
                }
                Err(e) => {
                    tracing::warn!("misagent copy_all failed: {}", describe_idevice_error(&e));
                }
            },
            Err(e) => {
                tracing::warn!("misagent connect failed: {}", describe_idevice_error(&e));
            }
        }
        (apps, profiles_map)
    };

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

        let exact_profile = match_profile(&profile_expiry_by_bundle, &bundle_id, false);
        let is_sideloaded = is_sideloaded_app_dict(dict, exact_profile.is_some());
        let matched_profile = exact_profile.or_else(|| {
            if is_sideloaded {
                match_profile(&profile_expiry_by_bundle, &bundle_id, true)
            } else {
                None
            }
        });

        let (profile_uuid, expires_at_epoch, days_remaining) = match matched_profile {
            Some((uuid, exp)) => {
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
            is_sideloaded,
        });
    }

    results.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(results)
}

/// AFC write chunk size (<= idevice's 1 MiB `MAX_TRANSFER`).
const AFC_UPLOAD_CHUNK_SIZE: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfcUploadStage {
    Connect,
    StatStaging,
    Mkdir,
    Open,
    Write,
    Close,
    Verify,
}

impl AfcUploadStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::StatStaging => "stat_staging",
            Self::Mkdir => "mkdir",
            Self::Open => "open",
            Self::Write => "write",
            Self::Close => "close",
            Self::Verify => "verify",
        }
    }
}

#[derive(Debug)]
struct AfcUploadFailure {
    stage: AfcUploadStage,
    offset: usize,
    total: usize,
    device_size: Option<usize>,
    cause: idevice::IdeviceError,
    detail: Option<String>,
}

impl AfcUploadFailure {
    fn is_eof_drop(&self) -> bool {
        matches!(self.stage, AfcUploadStage::Write | AfcUploadStage::Close)
            && is_tlseof_drop(&self.cause)
    }

    fn format_for(&self, remote_path: &str) -> String {
        let base_cause = self
            .detail
            .clone()
            .unwrap_or_else(|| describe_idevice_error(&self.cause));
        match (self.stage, self.device_size) {
            (AfcUploadStage::Write | AfcUploadStage::Close, Some(actual)) => format!(
                "AFC {} failed for {remote_path} at {}/{} bytes (device has {actual}/{} bytes): {base_cause}",
                self.stage.as_str(),
                self.offset,
                self.total,
                self.total,
            ),
            (AfcUploadStage::Write | AfcUploadStage::Close, None) => format!(
                "AFC {} failed for {remote_path} at {}/{} bytes: {base_cause}",
                self.stage.as_str(),
                self.offset,
                self.total,
            ),
            (AfcUploadStage::Verify, Some(actual)) => format!(
                "AFC verify failed for {remote_path}: device has {actual}/{} bytes ({base_cause})",
                self.total,
            ),
            _ => format!(
                "AFC {} failed for {remote_path}: {base_cause}",
                self.stage.as_str(),
            ),
        }
    }
}

/// True for a peer TCP/TLS EOF without `close_notify`. Matched on both
/// `ErrorKind::UnexpectedEof` and inner text because `tokio_rustls` surfaces it
/// as `Socket(io::Error)`.
fn is_tlseof_drop(e: &idevice::IdeviceError) -> bool {
    if matches!(e, idevice::IdeviceError::Socket(io_err) if io_err.kind() == std::io::ErrorKind::UnexpectedEof)
    {
        return true;
    }
    let text = describe_idevice_error(e).to_ascii_lowercase();
    text.contains("unexpected_eof")
        || text.contains("close_notify")
        || text.contains("unexpected eof")
}

/// Runs `stat_staging -> mkdir -> open -> chunked write (<=1 MiB) -> close -> verify`
/// on an already-connected `AfcClient`. Never retries `mk_dir` on a socket error
/// and preserves AFC `Status` errors verbatim (`IdeviceError::Afc`).
///
/// NOTE: On a mid-write/close EOF drop, the current `AfcClient` socket is dead;
/// callers MUST open a **fresh** `AfcClient` to check whether all bytes landed.
async fn afc_upload_on_client(
    afc: &mut AfcClient,
    remote_path: &str,
    ipa_bytes: &[u8],
    remove_existing: bool,
) -> std::result::Result<(), AfcUploadFailure> {
    let total = ipa_bytes.len();
    match afc.get_file_info("PublicStaging").await {
        Ok(_) => {}
        Err(idevice::IdeviceError::Afc(idevice::afc::errors::AfcError::ObjectNotFound)) => {
            match afc.mk_dir("PublicStaging").await {
                Ok(())
                | Err(idevice::IdeviceError::Afc(
                    idevice::afc::errors::AfcError::ObjectExists,
                )) => {}
                Err(e) => {
                    return Err(AfcUploadFailure {
                        stage: AfcUploadStage::Mkdir,
                        offset: 0,
                        total,
                        device_size: None,
                        cause: e,
                        detail: None,
                    });
                }
            }
        }
        Err(e) => {
            return Err(AfcUploadFailure {
                stage: AfcUploadStage::StatStaging,
                offset: 0,
                total,
                device_size: None,
                cause: e,
                detail: None,
            });
        }
    }

    // On retry, remove any partial file left behind by an earlier dropped upload
    // before reopening with WrOnly (O_WRONLY | O_CREAT | O_TRUNC).
    if remove_existing {
        match afc.remove(remote_path).await {
            Ok(())
            | Err(idevice::IdeviceError::Afc(idevice::afc::errors::AfcError::ObjectNotFound)) => {}
            Err(e) => {
                return Err(AfcUploadFailure {
                    stage: AfcUploadStage::Open,
                    offset: 0,
                    total,
                    device_size: None,
                    cause: e,
                    detail: None,
                });
            }
        }
    }

    let mut open_payload = (AfcFopenMode::WrOnly as u64).to_le_bytes().to_vec();
    open_payload.extend_from_slice(remote_path.as_bytes());
    let open_res = afc
        .send_op(
            idevice::afc::opcode::AfcOpcode::FileOpen,
            open_payload,
            Vec::new(),
        )
        .await
        .map_err(|e| AfcUploadFailure {
            stage: AfcUploadStage::Open,
            offset: 0,
            total,
            device_size: None,
            cause: e,
            detail: None,
        })?;
    if open_res.header_payload.len() < 8 {
        return Err(AfcUploadFailure {
            stage: AfcUploadStage::Open,
            offset: 0,
            total,
            device_size: None,
            cause: idevice::IdeviceError::UnexpectedResponse(
                "AFC FileOpen response header payload too short for fd".into(),
            ),
            detail: None,
        });
    }
    let fd_bytes = open_res.header_payload[..8].to_vec();

    // Send raw AFC FileOpen/Write/FileClose via `send_op` so a peer EOF during
    // write never trips idevice-0.1.68's `debug_assert!(false)` in
    // `InnerFileDescriptor::drop` (which panics debug builds when FileClose
    // fails on an already-closed socket).
    let mut write_err: Option<idevice::IdeviceError> = None;
    let mut offset = 0usize;
    while offset < total {
        let end = (offset + AFC_UPLOAD_CHUNK_SIZE).min(total);
        match afc
            .send_op(
                idevice::afc::opcode::AfcOpcode::Write,
                fd_bytes.clone(),
                ipa_bytes[offset..end].to_vec(),
            )
            .await
        {
            Ok(_) => offset = end,
            Err(e) => {
                write_err = Some(e);
                break;
            }
        }
    }

    // Close the device-side fd unless the socket is already gone with EOF.
    let should_close = write_err.as_ref().is_none_or(|e| !is_tlseof_drop(e));
    let close_res = if should_close {
        afc.send_op(
            idevice::afc::opcode::AfcOpcode::FileClose,
            fd_bytes,
            Vec::new(),
        )
        .await
        .map(|_| ())
    } else {
        Ok(())
    };

    if let Some(e) = write_err {
        return Err(AfcUploadFailure {
            stage: AfcUploadStage::Write,
            offset,
            total,
            device_size: None,
            cause: e,
            detail: None,
        });
    }
    if let Err(e) = close_res {
        return Err(AfcUploadFailure {
            stage: AfcUploadStage::Close,
            offset,
            total,
            device_size: None,
            cause: e,
            detail: None,
        });
    }

    let info = afc
        .get_file_info(remote_path)
        .await
        .map_err(|e| AfcUploadFailure {
            stage: AfcUploadStage::Verify,
            offset,
            total,
            device_size: None,
            cause: e,
            detail: None,
        })?;
    if info.size != total {
        return Err(AfcUploadFailure {
            stage: AfcUploadStage::Verify,
            offset,
            total,
            device_size: Some(info.size),
            cause: idevice::IdeviceError::UnexpectedResponse(format!(
                "size mismatch: expected {total}, got {}",
                info.size
            )),
            detail: Some("size mismatch after clean close".to_string()),
        });
    }
    Ok(())
}

/// Checks whether a previous EOF-dropped AFC write/close actually landed every
/// byte by opening a **fresh** `AfcClient` (never reusing the dead TLS socket).
async fn verify_remote_size_after_eof<F, Fut>(
    connect_fresh: &mut F,
    remote_path: &str,
    failure: &mut AfcUploadFailure,
) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<
        Output = std::result::Result<ServiceConnection<AfcClient>, idevice::IdeviceError>,
    >,
{
    match connect_fresh().await {
        Ok(mut fresh_afc) => match fresh_afc.get_file_info(remote_path).await {
            Ok(info) if info.size == failure.total => return true,
            Ok(info) => {
                failure.device_size = Some(info.size);
                failure.detail = Some(format!(
                    "{} (truncated before completion)",
                    describe_idevice_error(&failure.cause)
                ));
            }
            Err(verify_err) => {
                failure.detail = Some(format!(
                    "{} (fresh verify stat failed: {})",
                    describe_idevice_error(&failure.cause),
                    describe_idevice_error(&verify_err)
                ));
            }
        },
        Err(conn_err) => {
            failure.detail = Some(format!(
                "{} (fresh verify connect failed: {})",
                describe_idevice_error(&failure.cause),
                describe_idevice_error(&conn_err)
            ));
        }
    }
    false
}

/// Ensures `PublicStaging` exists and uploads `ipa_bytes` with stage-tagged
/// errors, post-EOF fresh-socket size verification, and one retry on a fresh
/// AFC connection (removing any partial file left by attempt 1).
async fn afc_upload_with_connector<F, Fut>(
    mut connect_fresh: F,
    remote_path: &str,
    ipa_bytes: &[u8],
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<
        Output = std::result::Result<ServiceConnection<AfcClient>, idevice::IdeviceError>,
    >,
{
    let mut attempt_errors: Vec<String> = Vec::new();
    for attempt in 0..2 {
        let mut afc = match connect_fresh().await {
            Ok(c) => c,
            Err(e) => {
                let f = AfcUploadFailure {
                    stage: AfcUploadStage::Connect,
                    offset: 0,
                    total: ipa_bytes.len(),
                    device_size: None,
                    cause: e,
                    detail: None,
                };
                attempt_errors.push(format!("attempt {}: {}", attempt + 1, f.format_for(remote_path)));
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                continue;
            }
        };

        match afc_upload_on_client(&mut afc, remote_path, ipa_bytes, attempt > 0).await {
            Ok(()) => return Ok(()),
            Err(mut f) => {
                drop(afc);
                if f.is_eof_drop()
                    && verify_remote_size_after_eof(&mut connect_fresh, remote_path, &mut f).await
                {
                    return Ok(());
                }
                attempt_errors.push(format!("attempt {}: {}", attempt + 1, f.format_for(remote_path)));
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
            }
        }
    }

    let summary = if attempt_errors.len() == 2 && attempt_errors[0] == attempt_errors[1] {
        attempt_errors.pop().unwrap_or_default()
    } else {
        attempt_errors.join(" | ")
    };
    Err(ZeroStoreError::DeviceInstall { message: summary })
}

async fn afc_upload_ipa_fresh<P: IdeviceProvider>(
    provider: &P,
    remote_path: &str,
    ipa_bytes: &[u8],
) -> Result<()> {
    afc_upload_with_connector(
        || connect_service_with_handshake::<AfcClient>(provider),
        remote_path,
        ipa_bytes,
    )
    .await
}

/// Uploads a signed `.ipa` via AFC (`PublicStaging/ZeroStore.ipa`) and installs it via
/// `installation_proxy` over the local loopback tunnel, reporting live progress percentages.
pub async fn install_ipa_over_loopback(
    pairing_bytes: &[u8],
    loopback_ip: &str,
    ipa_path: &Path,
    callback: Option<Arc<dyn InstallProgressCallback>>,
) -> Result<()> {
    if RpPairingFile::from_bytes(pairing_bytes).is_ok() {
        if !ipa_path.is_file() {
            return Err(ZeroStoreError::InvalidInput {
                message: format!("Signed IPA not found: {}", ipa_path.display()),
            });
        }
        let (addr, port_opt) = parse_loopback_endpoint(loopback_ip)?;
        let port = port_opt.ok_or_else(|| ZeroStoreError::Pairing {
            message: "RemotePairing requires a discovered _remotepairing._tcp port (host:port)."
                .to_string(),
        })?;
        if let Some(cb) = &callback {
            cb.on_progress(5, "Opening RemotePairing RSD tunnel".to_string());
        }
        let (mut rsd, mut handle, _) = open_remote_pairing_rsd(pairing_bytes, addr, port).await?;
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
        let mut rsd_attempts: Vec<String> = Vec::new();
        let mut uploaded = false;
        for attempt in 0..2 {
            let mut afc = match rsd.connect::<AfcClient>(&mut handle).await {
                Ok(c) => c,
                Err(e) => {
                    let f = AfcUploadFailure {
                        stage: AfcUploadStage::Connect,
                        offset: 0,
                        total: ipa_bytes.len(),
                        device_size: None,
                        cause: e,
                        detail: None,
                    };
                    rsd_attempts.push(format!(
                        "attempt {}: RSD {}",
                        attempt + 1,
                        f.format_for(&staging_name)
                    ));
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                    continue;
                }
            };
            match afc_upload_on_client(&mut afc, &staging_name, &ipa_bytes, attempt > 0).await {
                Ok(()) => {
                    uploaded = true;
                    break;
                }
                Err(mut f) => {
                    drop(afc);
                    if f.is_eof_drop() {
                        match rsd.connect::<AfcClient>(&mut handle).await {
                            Ok(mut fresh_afc) => {
                                match fresh_afc.get_file_info(&staging_name).await {
                                    Ok(info) if info.size == f.total => {
                                        uploaded = true;
                                        break;
                                    }
                                    Ok(info) => {
                                        f.device_size = Some(info.size);
                                        f.detail = Some(format!(
                                            "{} (truncated before completion)",
                                            describe_idevice_error(&f.cause)
                                        ));
                                    }
                                    Err(verify_err) => {
                                        f.detail = Some(format!(
                                            "{} (fresh verify stat failed: {})",
                                            describe_idevice_error(&f.cause),
                                            describe_idevice_error(&verify_err)
                                        ));
                                    }
                                }
                            }
                            Err(conn_err) => {
                                f.detail = Some(format!(
                                    "{} (fresh verify connect failed: {})",
                                    describe_idevice_error(&f.cause),
                                    describe_idevice_error(&conn_err)
                                ));
                            }
                        }
                    }
                    rsd_attempts.push(format!(
                        "attempt {}: RSD {}",
                        attempt + 1,
                        f.format_for(&staging_name)
                    ));
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
            }
        }
        if !uploaded {
            return Err(ZeroStoreError::DeviceInstall {
                message: rsd_attempts.join(" | "),
            });
        }
        if let Some(cb) = &callback {
            cb.on_progress(45, "Installing via RSD installation_proxy".to_string());
        }
        let mut inst = rsd
            .connect::<InstallationProxyClient>(&mut handle)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!(
                    "RSD InstallationProxy connect failed: {}",
                    describe_idevice_error(&e)
                ),
            })?;
        inst.install_with_callback(
            staging_name,
            None,
            |(percent, cb_opt)| async move {
                if let Some(cb) = cb_opt {
                    let scaled = 45 + ((percent.min(100) * 55) / 100) as u32;
                    cb.on_progress(scaled, format!("Installing app ({percent}%)"));
                }
            },
            callback.clone(),
        )
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!("installd failed: {}", describe_idevice_error(&e)),
        })?;
        if let Some(cb) = &callback {
            cb.on_progress(100, "Installed successfully".to_string());
        }
        return Ok(());
    }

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
    afc_upload_ipa_fresh(provider, &staging_name, &ipa_bytes).await?;

    if let Some(cb) = &callback {
        cb.on_progress(45, "Installing via installation_proxy".to_string());
    }

    let mut inst = connect_service_with_handshake::<InstallationProxyClient>(provider)
        .await
        .map_err(|e| ZeroStoreError::DeviceInstall {
            message: format!(
                "InstallationProxy connect failed: {}",
                describe_idevice_error(&e)
            ),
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

/// Creates a RemotePairing (`.rppairing`) record over USB via
/// `com.apple.dt.remotepairingdeviced.lockdown`. Required on iOS 17.4–26+
/// devices where raw TCP `lockdownd:62078` resets connections (`os error 54`).
pub async fn ensure_usb_remote_pairing_bundle(udid: &str) -> Result<Vec<u8>> {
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
    let service = RemotePairingLockdownService::connect(&provider)
        .await
        .map_err(|e| ZeroStoreError::Pairing {
            message: format!(
                "Failed connecting to remotepairingdeviced over USB: {}",
                describe_idevice_error(&e)
            ),
        })?;
    let mut rp_client = service
        .into_client("ZeroLoader")
        .map_err(|e| ZeroStoreError::Pairing {
            message: format!(
                "Failed initializing RemotePairing client: {}",
                describe_idevice_error(&e)
            ),
        })?;
    let mut rp_file = RpPairingFile::generate("ZeroLoader");
    tokio::time::timeout(
        Duration::from_secs(45),
        rp_client.connect(&mut rp_file, || async { "000000".to_string() }),
    )
    .await
    .map_err(|_| ZeroStoreError::Pairing {
        message: "Timed out waiting for iPhone Trust confirmation for RemotePairing".to_string(),
    })?
    .map_err(|e| ZeroStoreError::Pairing {
        message: format!(
            "USB RemotePairing failed: {}",
            describe_idevice_error(&e)
        ),
    })?;
    Ok(rp_file.to_bytes())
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

/// Inserts a parsed provisioning profile into `map` keyed by lowercased
/// App ID, keeping the entry with the **latest** expiration date so an older
/// expired profile can never overwrite a newly refreshed one.
fn insert_newest_profile(map: &mut BTreeMap<String, (String, i64)>, profile_bytes: &[u8]) {
    let Some((app_id, uuid, exp)) = parse_profile_summary(profile_bytes) else {
        return;
    };
    let key = app_id.to_ascii_lowercase();
    if key.is_empty() {
        return;
    }
    match map.get(&key) {
        Some((_, existing_exp)) if *existing_exp >= exp => {}
        _ => {
            map.insert(key, (uuid, exp));
        }
    }
}

/// Matches a lowercased bundle ID against `profiles_map` (case-insensitive).
/// Exact / suffix (`TEAMID.bundle.id`) matches are always checked first;
/// wildcard (`TEAMID.*`) matches are only considered when `allow_wildcard` is
/// true (i.e. when `installation_proxy` already confirmed the app is sideloaded).
fn match_profile<'a>(
    map: &'a BTreeMap<String, (String, i64)>,
    bundle_id: &str,
    allow_wildcard: bool,
) -> Option<&'a (String, i64)> {
    let target = bundle_id.to_ascii_lowercase();
    let suffix = format!(".{target}");
    if let Some((_, val)) = map
        .iter()
        .filter(|(app_id, _)| app_id.as_str() == target || app_id.ends_with(&suffix))
        .max_by_key(|(_, (_, exp))| *exp)
    {
        return Some(val);
    }
    if allow_wildcard {
        return map
            .iter()
            .filter(|(app_id, _)| app_id.as_str() == "*" || app_id.ends_with(".*"))
            .max_by_key(|(_, (_, exp))| *exp)
            .map(|(_, val)| val);
    }
    None
}

/// Reliably distinguishes sideloaded apps (including LiveContainer when
/// `misagent` fails or misses its profile) from App Store and Apple system apps
/// using `installation_proxy` metadata.
fn is_sideloaded_app_dict(dict: &plist::Dictionary, has_matched_profile: bool) -> bool {
    if has_matched_profile {
        return true;
    }
    if let Some(app_type) = dict.get("ApplicationType").and_then(|v| v.as_string()) {
        if app_type.eq_ignore_ascii_case("System") {
            return false;
        }
    }
    let signer = dict
        .get("SignerIdentity")
        .and_then(|v| v.as_string())
        .unwrap_or("");
    if signer == "Apple iPhone OS Application Signing" || signer.contains("App Store") {
        return false;
    }
    if signer.starts_with("Apple Development:")
        || signer.starts_with("iPhone Developer:")
        || signer.starts_with("Apple Distribution:")
        || signer.starts_with("iPhone Distribution:")
    {
        return true;
    }
    if dict
        .get("Entitlements")
        .and_then(|v| v.as_dictionary())
        .and_then(|e| e.get("get-task-allow"))
        .and_then(|v| v.as_boolean())
        == Some(true)
    {
        return true;
    }
    if dict.get("ProfileValidated").and_then(|v| v.as_boolean()) == Some(true) {
        return true;
    }
    false
}

fn parse_profile_summary(profile_bytes: &[u8]) -> Option<(String, String, i64)> {
    let text = String::from_utf8_lossy(profile_bytes);
    let start = text.find("<?xml").or_else(|| text.find("<plist"))?;
    let end_rel = text[start..].find("</plist>")?;
    let plist_slice = &text[start..start + end_rel + "</plist>".len()];
    let dict = plist::Value::from_reader(Cursor::new(plist_slice.as_bytes()))
        .ok()?
        .into_dictionary()?;

    let uuid = dict.get("UUID").and_then(|v| v.as_string()).unwrap_or("").to_string();
    let entitlements = dict
        .get("Entitlements")
        .and_then(|v| v.as_dictionary());
    let mut app_id = entitlements
        .and_then(|e| e.get("application-identifier"))
        .and_then(|v| v.as_string())
        .map(str::to_string)
        .unwrap_or_default();
    if app_id.is_empty() {
        // Fallbacks used by some provisioning tools (LiveContainer etc.):
        // AppIDName / application-identifier variants, else empty (matched
        // by bundle-ID suffix search in the caller, never fatal).
        app_id = dict
            .get("AppIDName")
            .and_then(|v| v.as_string())
            .map(str::to_string)
            .unwrap_or_default();
    }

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
        assert!(probe.format_ok);
        assert!(!probe.session_ok);
        assert!(probe.message.contains("_remotepairing._tcp"));
    }

    fn make_test_pairing_file() -> PairingFile {
        use rcgen::{CertificateParams, KeyPair};
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = CertificateParams::new(vec!["TestRoot".to_string()])
            .unwrap()
            .self_signed(&ca_key)
            .unwrap();
        let host_key = KeyPair::generate().unwrap();
        let host_cert = CertificateParams::new(vec!["TestHost".to_string()])
            .unwrap()
            .self_signed(&host_key)
            .unwrap();
        let dev_key = KeyPair::generate().unwrap();
        let dev_cert = CertificateParams::new(vec!["TestDevice".to_string()])
            .unwrap()
            .self_signed(&dev_key)
            .unwrap();

        let mut dict = plist::Dictionary::new();
        dict.insert(
            "DeviceCertificate".into(),
            plist::Value::Data(dev_cert.pem().into_bytes()),
        );
        dict.insert(
            "HostPrivateKey".into(),
            plist::Value::Data(host_key.serialize_pem().into_bytes()),
        );
        dict.insert(
            "HostCertificate".into(),
            plist::Value::Data(host_cert.pem().into_bytes()),
        );
        dict.insert(
            "RootPrivateKey".into(),
            plist::Value::Data(ca_key.serialize_pem().into_bytes()),
        );
        dict.insert(
            "RootCertificate".into(),
            plist::Value::Data(ca_cert.pem().into_bytes()),
        );
        dict.insert(
            "SystemBUID".into(),
            plist::Value::String("00000000-0000-0000-0000-000000000001".into()),
        );
        dict.insert(
            "HostID".into(),
            plist::Value::String("00000000-0000-0000-0000-000000000002".into()),
        );
        dict.insert(
            "WiFiMACAddress".into(),
            plist::Value::String("aa:bb:cc:dd:ee:ff".into()),
        );
        let mut buf = Vec::new();
        plist::Value::Dictionary(dict)
            .to_writer_xml(&mut buf)
            .unwrap();
        PairingFile::from_bytes(&buf).unwrap()
    }

    async fn read_framed_plist(stream: &mut tokio::net::TcpStream) -> Option<plist::Dictionary> {
        use tokio::io::AsyncReadExt;
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.ok()?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.ok()?;
        plist::from_bytes(&payload).ok()
    }

    async fn write_framed_plist(stream: &mut tokio::net::TcpStream, dict: plist::Dictionary) {
        use tokio::io::AsyncWriteExt;
        let mut xml = Vec::new();
        plist::Value::Dictionary(dict)
            .to_writer_xml(&mut xml)
            .unwrap();
        let len = (xml.len() as u32).to_be_bytes();
        let _ = stream.write_all(&len).await;
        let _ = stream.write_all(&xml).await;
        let _ = stream.flush().await;
    }

    #[test]
    fn describe_idevice_error_preserves_inner_causes() {
        let plist_err = plist::from_bytes::<plist::Dictionary>(b"<broken").unwrap_err();
        let err = idevice::IdeviceError::Plist(plist_err);
        let desc = describe_idevice_error(&err);
        assert!(desc.contains("plist error:"), "got: {desc}");
        assert!(!desc.eq("io on plist"), "inner cause must not be hidden: {desc}");

        let io = idevice::IdeviceError::Socket(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "peer reset",
        ));
        assert!(describe_idevice_error(&io).contains("peer reset"));
    }

    #[tokio::test]
    async fn probe_falls_back_to_direct_start_session_when_pre_session_getvalue_drops() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let query_type_count = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));

        let qt_c = query_type_count.clone();
        let req_c = requests.clone();
        let server = tokio::spawn(async move {
            // Connection 1: accepts QueryType, then drops socket on GetValue(ProductVersion)
            // (which idevice's start_session calls internally and ignores errors on!).
            if let Ok((mut s, _)) = listener.accept().await {
                while let Some(req) = read_framed_plist(&mut s).await {
                    let kind = req
                        .get("Request")
                        .and_then(|v| v.as_string())
                        .unwrap_or("")
                        .to_string();
                    req_c.lock().await.push(format!("c1:{kind}"));
                    if kind == "QueryType" {
                        qt_c.fetch_add(1, Ordering::SeqCst);
                        let mut resp = plist::Dictionary::new();
                        resp.insert("Type".into(), plist::Value::String("com.apple.mobile.lockdown".into()));
                        write_framed_plist(&mut s, resp).await;
                    } else if kind == "GetValue" {
                        drop(s);
                        break;
                    }
                }
            }
            // Connection 2: direct StartSession fallback — receives StartSession with no
            // preceding QueryType or GetValue, returns EnableSessionSSL: true, then closes
            // during TLS so we confirm the probe reached the TLS stage.
            if let Ok((mut s, _)) = listener.accept().await {
                if let Some(req) = read_framed_plist(&mut s).await {
                    let kind = req
                        .get("Request")
                        .and_then(|v| v.as_string())
                        .unwrap_or("")
                        .to_string();
                    req_c.lock().await.push(format!("c2:{kind}"));
                    if kind == "StartSession" {
                        let mut resp = plist::Dictionary::new();
                        resp.insert("EnableSessionSSL".into(), plist::Value::Boolean(true));
                        resp.insert("SessionID".into(), plist::Value::String("TEST-SESSION".into()));
                        write_framed_plist(&mut s, resp).await;
                    }
                }
            }
        });

        let pf = make_test_pairing_file();
        let mut probe = PairingProbe::new();
        probe.format_ok = true;
        let out = probe_pairing_addr(pf, "127.0.0.1".parse().unwrap(), port, probe).await;
        server.await.unwrap();

        let seen = requests.lock().await.clone();
        assert_eq!(query_type_count.load(Ordering::SeqCst), 1);
        assert_eq!(seen, vec!["c1:QueryType", "c1:GetValue", "c2:StartSession"]);
        assert!(out.transport_ok);
        assert!(out.lockdownd_ok);
        assert!(!out.session_ok);
        assert!(
            out.message.contains("StartSession/TLS failed"),
            "expected TLS-stage diagnostic, got: {}",
            out.message
        );
    }

    #[tokio::test]
    async fn probe_does_not_resend_query_type_on_reconnect_after_socket_drop() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let seen_c = seen.clone();

        let server = tokio::spawn(async move {
            // Connection 1: drop immediately on QueryType.
            if let Ok((mut s, _)) = listener.accept().await {
                if let Some(req) = read_framed_plist(&mut s).await {
                    let kind = req
                        .get("Request")
                        .and_then(|v| v.as_string())
                        .unwrap_or("")
                        .to_string();
                    seen_c.lock().await.push(format!("c1:{kind}"));
                }
                drop(s);
            }
            // Connection 2: must NOT start with QueryType; gets idevice start_session's
            // GetValue(ProductVersion) then StartSession.
            if let Ok((mut s, _)) = listener.accept().await {
                while let Some(req) = read_framed_plist(&mut s).await {
                    let kind = req
                        .get("Request")
                        .and_then(|v| v.as_string())
                        .unwrap_or("")
                        .to_string();
                    seen_c.lock().await.push(format!("c2:{kind}"));
                    if kind == "GetValue" {
                        let mut resp = plist::Dictionary::new();
                        resp.insert("Value".into(), plist::Value::String("26.7.1".into()));
                        write_framed_plist(&mut s, resp).await;
                    } else if kind == "StartSession" {
                        let mut resp = plist::Dictionary::new();
                        resp.insert("Error".into(), plist::Value::String("InvalidHostID".into()));
                        write_framed_plist(&mut s, resp).await;
                        break;
                    }
                }
            }
        });

        let pf = make_test_pairing_file();
        let mut probe = PairingProbe::new();
        probe.format_ok = true;
        let out = probe_pairing_addr(pf, "127.0.0.1".parse().unwrap(), port, probe).await;
        server.await.unwrap();

        let recorded = seen.lock().await.clone();
        assert_eq!(recorded, vec!["c1:QueryType", "c2:GetValue", "c2:StartSession"]);
        assert!(out.transport_ok);
        assert!(!out.session_ok);
        assert!(
            out.message.contains("device does not have pairing file"),
            "expected InvalidHostID message, got: {}",
            out.message
        );
    }

    // MARK: - Mock AFC TCP server helpers & unit tests

    async fn read_afc_packet(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(idevice::afc::opcode::AfcOpcode, u64, Vec<u8>, Vec<u8>)> {
        use idevice::afc::opcode::AfcOpcode;
        use tokio::io::AsyncReadExt;
        let mut hdr = [0u8; 40];
        stream.read_exact(&mut hdr).await.ok()?;
        let magic = u64::from_le_bytes(hdr[0..8].try_into().ok()?);
        assert_eq!(magic, idevice::afc::MAGIC);
        let entire_len = u64::from_le_bytes(hdr[8..16].try_into().ok()?) as usize;
        let header_payload_len = u64::from_le_bytes(hdr[16..24].try_into().ok()?) as usize;
        let packet_num = u64::from_le_bytes(hdr[24..32].try_into().ok()?);
        let op = AfcOpcode::try_from(u64::from_le_bytes(hdr[32..40].try_into().ok()?)).ok()?;
        let mut hp = vec![0u8; header_payload_len.saturating_sub(40)];
        if !hp.is_empty() {
            stream.read_exact(&mut hp).await.ok()?;
        }
        let mut payload = vec![0u8; entire_len.saturating_sub(header_payload_len)];
        if !payload.is_empty() {
            stream.read_exact(&mut payload).await.ok()?;
        }
        Some((op, packet_num, hp, payload))
    }

    async fn write_afc_packet(
        stream: &mut tokio::net::TcpStream,
        op: idevice::afc::opcode::AfcOpcode,
        packet_num: u64,
        header_payload: &[u8],
        payload: &[u8],
    ) {
        use tokio::io::AsyncWriteExt;
        let header_len = 40 + header_payload.len() as u64;
        let entire_len = header_len + payload.len() as u64;
        let mut out = Vec::with_capacity(entire_len as usize);
        out.extend_from_slice(&idevice::afc::MAGIC.to_le_bytes());
        out.extend_from_slice(&entire_len.to_le_bytes());
        out.extend_from_slice(&header_len.to_le_bytes());
        out.extend_from_slice(&packet_num.to_le_bytes());
        out.extend_from_slice(&(op as u64).to_le_bytes());
        out.extend_from_slice(header_payload);
        out.extend_from_slice(payload);
        let _ = stream.write_all(&out).await;
        let _ = stream.flush().await;
    }

    async fn write_afc_status(
        stream: &mut tokio::net::TcpStream,
        packet_num: u64,
        code: u64,
    ) {
        write_afc_packet(
            stream,
            idevice::afc::opcode::AfcOpcode::Status,
            packet_num,
            &code.to_le_bytes(),
            &[],
        )
        .await;
    }

    async fn write_afc_file_info(
        stream: &mut tokio::net::TcpStream,
        packet_num: u64,
        size: usize,
        is_dir: bool,
    ) {
        let mut payload = Vec::new();
        let ifmt = if is_dir { "S_IFDIR" } else { "S_IFREG" };
        for (k, v) in [
            ("st_size", size.to_string()),
            ("st_blocks", ((size + 511) / 512).to_string()),
            ("st_birthtime", "1700000000000000000".to_string()),
            ("st_mtime", "1700000000000000000".to_string()),
            ("st_nlink", "1".to_string()),
            ("st_ifmt", ifmt.to_string()),
        ] {
            payload.extend_from_slice(k.as_bytes());
            payload.push(0);
            payload.extend_from_slice(v.as_bytes());
            payload.push(0);
        }
        write_afc_packet(
            stream,
            idevice::afc::opcode::AfcOpcode::Data,
            packet_num,
            &[],
            &payload,
        )
        .await;
    }

    async fn connect_mock_afc(port: u16) -> std::result::Result<ServiceConnection<AfcClient>, idevice::IdeviceError> {
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        let client = AfcClient::new(idevice::Idevice::new(Box::new(stream), "MockAFC"));
        Ok(ServiceConnection {
            client,
            _lockdown: None,
        })
    }

    #[tokio::test]
    async fn afc_upload_happy_path_stat_mkdir_open_write_close_verify() {
        use idevice::afc::opcode::AfcOpcode;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_payload: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
        let ops = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let received = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
        let ops_c = ops.clone();
        let recv_c = received.clone();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut staging_exists = false;
            while let Some((op, pkt_num, hp, payload)) = read_afc_packet(&mut s).await {
                match op {
                    AfcOpcode::GetFileInfo => {
                        let path = String::from_utf8_lossy(&hp).into_owned();
                        ops_c.lock().await.push(format!("stat:{path}"));
                        if path == "PublicStaging" {
                            if staging_exists {
                                write_afc_file_info(&mut s, pkt_num, 0, true).await;
                            } else {
                                write_afc_status(&mut s, pkt_num, 8).await; // ObjectNotFound
                            }
                        } else {
                            let len = recv_c.lock().await.len();
                            write_afc_file_info(&mut s, pkt_num, len, false).await;
                        }
                    }
                    AfcOpcode::MakeDir => {
                        staging_exists = true;
                        ops_c.lock().await.push("mkdir".into());
                        write_afc_status(&mut s, pkt_num, 0).await;
                    }
                    AfcOpcode::FileOpen => {
                        ops_c.lock().await.push("open".into());
                        write_afc_packet(
                            &mut s,
                            AfcOpcode::FileOpenRes,
                            pkt_num,
                            &1u64.to_le_bytes(),
                            &[],
                        )
                        .await;
                    }
                    AfcOpcode::Write => {
                        assert!(payload.len() <= 1024 * 1024, "AFC write exceeded 1 MiB");
                        ops_c.lock().await.push(format!("write:{}", payload.len()));
                        recv_c.lock().await.extend_from_slice(&payload);
                        write_afc_status(&mut s, pkt_num, 0).await;
                    }
                    AfcOpcode::FileClose => {
                        ops_c.lock().await.push("close".into());
                        write_afc_status(&mut s, pkt_num, 0).await;
                        break;
                    }
                    _ => write_afc_status(&mut s, pkt_num, 15).await,
                }
            }
            // Allow final verify stat on same connection
            if let Some((AfcOpcode::GetFileInfo, pkt_num, hp, _)) = read_afc_packet(&mut s).await {
                let path = String::from_utf8_lossy(&hp).into_owned();
                ops_c.lock().await.push(format!("stat:{path}"));
                let len = recv_c.lock().await.len();
                write_afc_file_info(&mut s, pkt_num, len, false).await;
            }
        });

        let mut afc = connect_mock_afc(port).await.unwrap();
        afc_upload_on_client(
            &mut afc,
            "PublicStaging/test.ipa",
            &expected_payload,
            false,
        )
        .await
        .unwrap();
        drop(afc);
        server.await.unwrap();

        assert_eq!(*received.lock().await, expected_payload);
        let seen = ops.lock().await.clone();
        assert_eq!(seen[0], "stat:PublicStaging");
        assert_eq!(seen[1], "mkdir");
        assert_eq!(seen[2], "open");
        assert!(seen.contains(&"close".to_string()));
        assert_eq!(seen.last().map(String::as_str), Some("stat:PublicStaging/test.ipa"));
    }

    #[tokio::test]
    async fn afc_upload_surfaces_afc_status_error_not_socket_eof() {
        use idevice::afc::opcode::AfcOpcode;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            while let Some((op, pkt_num, _hp, _payload)) = read_afc_packet(&mut s).await {
                match op {
                    AfcOpcode::GetFileInfo => write_afc_file_info(&mut s, pkt_num, 0, true).await,
                    AfcOpcode::FileOpen => {
                        write_afc_packet(
                            &mut s,
                            AfcOpcode::FileOpenRes,
                            pkt_num,
                            &1u64.to_le_bytes(),
                            &[],
                        )
                        .await;
                    }
                    AfcOpcode::Write => {
                        write_afc_status(&mut s, pkt_num, 18).await; // NoSpaceLeft
                    }
                    AfcOpcode::FileClose => {
                        write_afc_status(&mut s, pkt_num, 0).await;
                        break;
                    }
                    _ => write_afc_status(&mut s, pkt_num, 0).await,
                }
            }
        });

        let mut afc = connect_mock_afc(port).await.unwrap();
        let err = afc_upload_on_client(&mut afc, "PublicStaging/full.ipa", &vec![1u8; 4096], false)
            .await
            .unwrap_err();
        drop(afc);
        server.await.unwrap();

        let msg = err.format_for("PublicStaging/full.ipa");
        assert_eq!(err.stage, AfcUploadStage::Write);
        assert!(msg.contains("NoSpaceLeft") || msg.contains("No space left"), "got: {msg}");
        assert!(!msg.contains("unexpected_eof"), "must not mask AFC Status as EOF: {msg}");
    }

    #[tokio::test]
    async fn afc_upload_stops_at_stat_staging_on_socket_drop() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ops = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let ops_c = ops.clone();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            if let Some((op, _pkt_num, _hp, _payload)) = read_afc_packet(&mut s).await {
                ops_c.lock().await.push(format!("{op:?}"));
            }
            drop(s);
        });

        let mut afc = connect_mock_afc(port).await.unwrap();
        let err = afc_upload_on_client(&mut afc, "PublicStaging/drop.ipa", b"abc", false)
            .await
            .unwrap_err();
        server.await.unwrap();

        assert_eq!(err.stage, AfcUploadStage::StatStaging);
        assert_eq!(ops.lock().await.len(), 1, "must not send MakeDir on dead socket");
        let msg = err.format_for("PublicStaging/drop.ipa");
        assert!(msg.contains("stat_staging"), "got: {msg}");
    }

    #[tokio::test]
    async fn afc_upload_succeeds_after_eof_when_fresh_verify_confirms_full_size() {
        use idevice::afc::opcode::AfcOpcode;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let total = 300 * 1024;
        let payload = vec![7u8; total];

        let server = tokio::spawn(async move {
            // Connection 1: receive all bytes, then drop before final Write Status ACK.
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut got = 0usize;
            while let Some((op, pkt_num, _hp, data)) = read_afc_packet(&mut s1).await {
                match op {
                    AfcOpcode::GetFileInfo => write_afc_file_info(&mut s1, pkt_num, 0, true).await,
                    AfcOpcode::FileOpen => {
                        write_afc_packet(
                            &mut s1,
                            AfcOpcode::FileOpenRes,
                            pkt_num,
                            &1u64.to_le_bytes(),
                            &[],
                        )
                        .await;
                    }
                    AfcOpcode::Write => {
                        got += data.len();
                        if got == total {
                            drop(s1);
                            break;
                        }
                        write_afc_status(&mut s1, pkt_num, 0).await;
                    }
                    _ => write_afc_status(&mut s1, pkt_num, 0).await,
                }
            }
            // Connection 2 (fresh verify): report full size on disk.
            let (mut s2, _) = listener.accept().await.unwrap();
            if let Some((AfcOpcode::GetFileInfo, pkt_num, _hp, _)) = read_afc_packet(&mut s2).await {
                write_afc_file_info(&mut s2, pkt_num, got, false).await;
            }
        });

        afc_upload_with_connector(|| connect_mock_afc(port), "PublicStaging/landed.ipa", &payload)
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn afc_upload_reports_truncated_bytes_after_eof_on_fresh_verify() {
        use idevice::afc::opcode::AfcOpcode;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let total = 600 * 1024;
        let payload = vec![9u8; total];

        let server = tokio::spawn(async move {
            for attempt in 0..2 {
                // Upload connection: drop after first chunk (256 KiB).
                let (mut s, _) = listener.accept().await.unwrap();
                let mut got = 0usize;
                while let Some((op, pkt_num, _hp, data)) = read_afc_packet(&mut s).await {
                    match op {
                        AfcOpcode::GetFileInfo => {
                            write_afc_file_info(&mut s, pkt_num, 0, true).await;
                        }
                        AfcOpcode::RemovePath => {
                            assert_eq!(attempt, 1, "retry should remove stale partial file");
                            write_afc_status(&mut s, pkt_num, 0).await;
                        }
                        AfcOpcode::FileOpen => {
                            write_afc_packet(
                                &mut s,
                                AfcOpcode::FileOpenRes,
                                pkt_num,
                                &1u64.to_le_bytes(),
                                &[],
                            )
                            .await;
                        }
                        AfcOpcode::Write => {
                            got += data.len();
                            drop(s);
                            break;
                        }
                        _ => write_afc_status(&mut s, pkt_num, 0).await,
                    }
                }
                // Fresh verify connection: report truncated size (256 KiB).
                let (mut sv, _) = listener.accept().await.unwrap();
                if let Some((AfcOpcode::GetFileInfo, pkt_num, _hp, _)) =
                    read_afc_packet(&mut sv).await
                {
                    write_afc_file_info(&mut sv, pkt_num, got, false).await;
                }
            }
        });

        let err = afc_upload_with_connector(
            || connect_mock_afc(port),
            "PublicStaging/trunc.ipa",
            &payload,
        )
        .await
        .unwrap_err();
        server.await.unwrap();

        let msg = err.to_string();
        assert!(msg.contains("AFC write failed"), "got: {msg}");
        assert!(msg.contains("device has 262144/614400 bytes"), "got: {msg}");
        assert!(msg.contains("truncated before completion"), "got: {msg}");
    }

    #[tokio::test]
    async fn afc_upload_reports_verify_mismatch_after_clean_close() {
        use idevice::afc::opcode::AfcOpcode;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut open_done = false;
            while let Some((op, pkt_num, _hp, _data)) = read_afc_packet(&mut s).await {
                match op {
                    AfcOpcode::GetFileInfo if !open_done => {
                        write_afc_file_info(&mut s, pkt_num, 0, true).await;
                    }
                    AfcOpcode::FileOpen => {
                        open_done = true;
                        write_afc_packet(
                            &mut s,
                            AfcOpcode::FileOpenRes,
                            pkt_num,
                            &1u64.to_le_bytes(),
                            &[],
                        )
                        .await;
                    }
                    AfcOpcode::Write => write_afc_status(&mut s, pkt_num, 0).await,
                    AfcOpcode::FileClose => write_afc_status(&mut s, pkt_num, 0).await,
                    AfcOpcode::GetFileInfo => {
                        write_afc_file_info(&mut s, pkt_num, 123, false).await;
                        break;
                    }
                    _ => write_afc_status(&mut s, pkt_num, 0).await,
                }
            }
        });

        let mut afc = connect_mock_afc(port).await.unwrap();
        let err = afc_upload_on_client(&mut afc, "PublicStaging/short.ipa", &vec![1u8; 4096], false)
            .await
            .unwrap_err();
        drop(afc);
        server.await.unwrap();

        assert_eq!(err.stage, AfcUploadStage::Verify);
        let msg = err.format_for("PublicStaging/short.ipa");
        assert!(msg.contains("verify failed") && msg.contains("123/4096"), "got: {msg}");
    }

    // MARK: - Sideloaded detection & profile matching tests

    fn make_test_profile_xml(app_id: &str, uuid: &str, exp_iso: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <plist version=\"1.0\"><dict>\
            <key>UUID</key><string>{uuid}</string>\
            <key>ExpirationDate</key><date>{exp_iso}</date>\
            <key>Entitlements</key><dict>\
            <key>application-identifier</key><string>{app_id}</string>\
            </dict></dict></plist>"
        )
        .into_bytes()
    }

    #[test]
    fn profile_summary_keeps_newest_expiration_and_matches_wildcard() {
        let mut map = BTreeMap::new();
        let old_p = make_test_profile_xml("TEAM1.com.kdt.LiveContainer.TEAM1", "old-uuid", "2026-01-01T00:00:00Z");
        let new_p = make_test_profile_xml("TEAM1.com.kdt.livecontainer.team1", "new-uuid", "2027-01-05T00:00:00Z");
        let wild_p = make_test_profile_xml("TEAM1.*", "wild-uuid", "2027-02-01T00:00:00Z");

        insert_newest_profile(&mut map, &new_p);
        insert_newest_profile(&mut map, &old_p);
        insert_newest_profile(&mut map, &wild_p);

        // Case-insensitive exact match must keep newer profile (never overwritten by old).
        let exact = match_profile(&map, "com.kdt.livecontainer.TEAM1", false).unwrap();
        assert_eq!(exact.0, "new-uuid");

        // Wildcard must NOT match when allow_wildcard == false (prevents matching App Store apps).
        assert!(match_profile(&map, "com.whatsapp.WhatsApp", false).is_none());

        // Wildcard matches when allow_wildcard == true (confirmed sideloaded app without explicit profile).
        let wild = match_profile(&map, "com.example.sideload", true).unwrap();
        assert_eq!(wild.0, "wild-uuid");
    }

    #[test]
    fn detects_sideloaded_livecontainer_without_misagent_profile() {
        // LiveContainer signed by a personal team (no misagent profile match).
        let mut lc = plist::Dictionary::new();
        lc.insert("ApplicationType".into(), plist::Value::String("User".into()));
        lc.insert(
            "SignerIdentity".into(),
            plist::Value::String("Apple Development: Dev User (TEAM1)".into()),
        );
        assert!(is_sideloaded_app_dict(&lc, false));

        // ProfileValidated + get-task-allow without SignerIdentity string.
        let mut ent = plist::Dictionary::new();
        ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
        let mut dev = plist::Dictionary::new();
        dev.insert("ApplicationType".into(), plist::Value::String("User".into()));
        dev.insert("Entitlements".into(), plist::Value::Dictionary(ent));
        assert!(is_sideloaded_app_dict(&dev, false));

        // App Store app must NOT be flagged as sideloaded.
        let mut store_app = plist::Dictionary::new();
        store_app.insert("ApplicationType".into(), plist::Value::String("User".into()));
        store_app.insert(
            "SignerIdentity".into(),
            plist::Value::String("Apple iPhone OS Application Signing".into()),
        );
        assert!(!is_sideloaded_app_dict(&store_app, false));

        // System app must NOT be flagged as sideloaded.
        let mut sys = plist::Dictionary::new();
        sys.insert("ApplicationType".into(), plist::Value::String("System".into()));
        assert!(!is_sideloaded_app_dict(&sys, false));
    }
}
