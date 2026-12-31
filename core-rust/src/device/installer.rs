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
/// `StartSession` fallback (see above).
async fn connect_service_with_handshake<T: IdeviceService>(
    provider: &dyn IdeviceProvider,
) -> std::result::Result<ServiceConnection<T>, idevice::IdeviceError> {
    let lockdown = lockdown_with_handshake(provider).await?;
    let pairing_file = provider.get_pairing_file().await?;
    let (mut lockdown, legacy) =
        start_lockdown_session_with_fallback(provider, lockdown, &pairing_file).await?;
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
    let client = T::from_stream(idevice_conn).await?;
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
        let apps = inst_client
            .get_apps(Some("User"), None)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!("Failed querying installed apps: {e}"),
            })?;
        let mut profiles_map: BTreeMap<String, (String, i64)> = BTreeMap::new();
        if let Ok(mut misagent) = rsd.connect::<MisagentClient>(&mut handle).await {
            if let Ok(profiles) = misagent.copy_all().await {
                for raw_profile in profiles {
                    if let Some((app_id, uuid, exp)) = parse_profile_summary(&raw_profile) {
                        profiles_map.insert(app_id, (uuid, exp));
                    }
                }
            }
        }
        (apps, profiles_map)
    } else {
        let provider = build_tcp_provider(pairing_bytes, loopback_ip)?;

        let mut inst_client = connect_service_with_handshake::<InstallationProxyClient>(&provider)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!("Failed connecting to installation_proxy: {e}"),
            })?;

        let apps = inst_client
            .get_apps(Some("User"), None)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!("Failed querying installed apps: {e}"),
            })?;

        // Map AppID prefix / bundle ID suffix -> (UUID, ExpirationEpoch) via misagent
        let mut profiles_map: BTreeMap<String, (String, i64)> = BTreeMap::new();
        if let Ok(mut misagent) = connect_service_with_handshake::<MisagentClient>(&provider).await {
            if let Ok(profiles) = misagent.copy_all().await {
                for raw_profile in profiles {
                    if let Some((app_id, uuid, exp)) = parse_profile_summary(&raw_profile) {
                        profiles_map.insert(app_id, (uuid, exp));
                    }
                }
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

/// True for the "peer closed without TLS close_notify" EOF that lockdownd
/// produces when it drops an established session socket. Matched on the
/// inner io error text (`unexpected_eof` / `close_notify`) rather than the
/// variant, because idevice surfaces it as `Socket(io::Error)`.
fn is_tlseof_drop(e: &idevice::IdeviceError) -> bool {
    let text = describe_idevice_error(e).to_ascii_lowercase();
    text.contains("unexpected_eof")
        || text.contains("close_notify")
        || text.contains("unexpected eof")
}

/// Uploads `ipa_bytes` to `remote_path` over AFC in 256 KiB chunks,
/// verifying the on-device size afterwards. `write_entire` sends 1 MiB
/// packets; over the loopback route the device-side AFC/TLS stack can drop
/// the socket mid-packet, which reads back as a rustls `unexpected_eof`
/// even when every byte already landed. Smaller chunks plus the size check
/// make a completed-but-unacknowledged upload succeed instead of failing,
/// and a genuinely truncated file fails here with the byte counts named.
/// The `ServiceConnection` lockdown guard must stay alive for the whole
/// upload (see its docs).
async fn afc_upload_verified(
    afc: &mut ServiceConnection<AfcClient>,
    remote_path: &str,
    ipa_bytes: &[u8],
) -> std::result::Result<(), idevice::IdeviceError> {
    if afc.get_file_info("PublicStaging").await.is_err() {
        afc.mk_dir("PublicStaging").await?;
    }
    let mut fd = afc.open(remote_path, AfcFopenMode::WrOnly).await?;
    const CHUNK: usize = 256 * 1024;
    let mut write_err: Option<idevice::IdeviceError> = None;
    let mut offset = 0usize;
    while offset < ipa_bytes.len() {
        let end = (offset + CHUNK).min(ipa_bytes.len());
        match fd.write_entire(&ipa_bytes[offset..end]).await {
            Ok(()) => offset = end,
            Err(e) => {
                write_err = Some(e);
                break;
            }
        }
    }
    let close_res = fd.close().await;
    if write_err.is_none() {
        close_res?;
        // Clean close: still confirm the device holds every byte.
        let info = afc.get_file_info(remote_path).await?;
        if info.size != ipa_bytes.len() {
            return Err(idevice::IdeviceError::UnexpectedResponse(format!(
                "AFC upload truncated: device has {} of {} bytes",
                info.size,
                ipa_bytes.len()
            )));
        }
        return Ok(());
    }
    let write_err = write_err.expect("write_err set above");
    if is_tlseof_drop(&write_err) {
        // The peer may have received everything and only the final
        // acknowledgement was lost in the drop. The size stat is the truth.
        match afc.get_file_info(remote_path).await {
            Ok(info) if info.size == ipa_bytes.len() => return Ok(()),
            Ok(info) => {
                return Err(idevice::IdeviceError::UnexpectedResponse(format!(
                    "AFC upload dropped mid-write after {}/{} bytes (device has {})",
                    offset,
                    ipa_bytes.len(),
                    info.size
                )));
            }
            Err(_) => return Err(write_err),
        }
    }
    Err(write_err)
}

/// Ensures `PublicStaging` exists (stat-or-create, like idevice's
/// `ensure_public_staging`) and uploads `ipa_bytes`. On any failure the
/// caller retries once on a FRESH AFC connection (fresh lockdown session +
/// fresh service socket).
async fn afc_upload_ipa_fresh<P: IdeviceProvider>(
    provider: &P,
    remote_path: &str,
    ipa_bytes: &[u8],
) -> Result<()> {
    let mut last_err: Option<idevice::IdeviceError> = None;
    for _attempt in 0..2 {
        let mut afc = match connect_service_with_handshake::<AfcClient>(provider).await {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        match afc_upload_verified(&mut afc, remote_path, ipa_bytes).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(Duration::from_millis(400)).await;
                continue;
            }
        }
    }
    Err(ZeroStoreError::DeviceInstall {
        message: format!(
            "AFC upload failed for {remote_path}: {}",
            last_err
                .as_ref()
                .map(describe_idevice_error)
                .unwrap_or_else(|| "unknown error".to_string())
        ),
    })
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
        let mut afc = rsd
            .connect::<AfcClient>(&mut handle)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!("RSD AFC connect failed: {}", describe_idevice_error(&e)),
            })?;
        // Stat-or-create then open/write via write_entire (idevice helper parity).
        if afc.get_file_info("PublicStaging").await.is_err() {
            afc.mk_dir("PublicStaging").await.map_err(|e| {
                ZeroStoreError::DeviceInstall {
                    message: format!(
                        "AFC mkdir PublicStaging failed: {}",
                        describe_idevice_error(&e)
                    ),
                }
            })?;
        }
        let mut fd = afc
            .open(&staging_name, AfcFopenMode::WrOnly)
            .await
            .map_err(|e| ZeroStoreError::DeviceInstall {
                message: format!(
                    "AFC open failed for {staging_name}: {}",
                    describe_idevice_error(&e)
                ),
            })?;
        // Chunked upload with on-device size verification (256 KiB writes;
        // a lost final ACK after a peer drop still succeeds if size matches).
        let mut write_err: Option<idevice::IdeviceError> = None;
        const RSD_CHUNK: usize = 256 * 1024;
        let mut offset = 0usize;
        while offset < ipa_bytes.len() {
            let end = (offset + RSD_CHUNK).min(ipa_bytes.len());
            match fd.write_entire(&ipa_bytes[offset..end]).await {
                Ok(()) => offset = end,
                Err(e) => {
                    write_err = Some(e);
                    break;
                }
            }
        }
        let close_res = fd.close().await;
        match write_err {
            None => {
                close_res.map_err(|e| ZeroStoreError::DeviceInstall {
                    message: format!("AFC close failed: {}", describe_idevice_error(&e)),
                })?;
            }
            Some(e) if is_tlseof_drop(&e) => {
                match afc.get_file_info(&staging_name).await {
                    Ok(info) if info.size == ipa_bytes.len() => {}
                    Ok(info) => {
                        return Err(ZeroStoreError::DeviceInstall {
                            message: format!(
                                "AFC upload dropped mid-write after {offset}/{} bytes (device has {})",
                                ipa_bytes.len(),
                                info.size
                            ),
                        });
                    }
                    Err(_) => {
                        return Err(ZeroStoreError::DeviceInstall {
                            message: format!(
                                "AFC write failed: {}",
                                describe_idevice_error(&e)
                            ),
                        });
                    }
                }
            }
            Some(e) => {
                return Err(ZeroStoreError::DeviceInstall {
                    message: format!("AFC write failed: {}", describe_idevice_error(&e)),
                });
            }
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
            message: format!("installd failed: {e}"),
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
}
