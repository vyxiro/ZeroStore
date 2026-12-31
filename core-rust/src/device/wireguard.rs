use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

use crate::auth::keychain::KeychainStore;
use crate::error::{Result, ZeroStoreError};

pub const WIREGUARD_KEYPAIR_KEY: &str = "zerostore.wireguard.keypair.v1";
pub const DEFAULT_WG_PORT: u16 = 51820;
pub const DEFAULT_WG_CLIENT_IP: &str = "10.7.0.2";
pub const DEFAULT_WG_DEVICE_IP: &str = "10.7.0.1";
pub const WIREGUARD_MTU: usize = 1280;
const WG_TCP_BUFFER_SIZE: usize = 64 * 1024;
const MAX_PENDING_SEND_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize, uniffi::Record)]
pub struct WireGuardProxyStatus {
    pub running: bool,
    pub bind_addr: String,
    pub handshakes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub active_flows: u64,
    pub last_peer_seen_epoch: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct ProxyCounters {
    handshakes: AtomicU64,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    active_flows: AtomicU64,
    last_peer_seen_epoch: AtomicI64,
    last_error: Mutex<Option<String>>,
}

impl ProxyCounters {
    fn reset(&self) {
        self.handshakes.store(0, Ordering::Relaxed);
        self.rx_packets.store(0, Ordering::Relaxed);
        self.tx_packets.store(0, Ordering::Relaxed);
        self.active_flows.store(0, Ordering::Relaxed);
        self.last_peer_seen_epoch.store(0, Ordering::Relaxed);
        if let Ok(mut g) = self.last_error.lock() {
            *g = None;
        }
    }

    fn set_error(&self, msg: String) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(msg);
        }
    }

    fn snapshot(&self, running: bool, bind_addr: String) -> WireGuardProxyStatus {
        let seen = self.last_peer_seen_epoch.load(Ordering::Relaxed);
        let last_error = self.last_error.lock().ok().and_then(|g| g.clone());
        WireGuardProxyStatus {
            running,
            bind_addr,
            handshakes: self.handshakes.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            active_flows: self.active_flows.load(Ordering::Relaxed),
            last_peer_seen_epoch: (seen > 0).then_some(seen),
            last_error,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireGuardKeypair {
    pub server_private_key_b64: String,
    pub server_public_key_b64: String,
    pub client_private_key_b64: String,
    pub client_public_key_b64: String,
    pub port: u16,
    pub client_ip: String,
    pub device_ip: String,
}

impl WireGuardKeypair {
    pub fn generate(port: u16) -> Self {
        let server_priv = StaticSecret::random_from_rng(rand_core_os_rng());
        let server_pub = PublicKey::from(&server_priv);
        let client_priv = StaticSecret::random_from_rng(rand_core_os_rng());
        let client_pub = PublicKey::from(&client_priv);

        Self {
            server_private_key_b64: B64.encode(server_priv.to_bytes()),
            server_public_key_b64: B64.encode(server_pub.as_bytes()),
            client_private_key_b64: B64.encode(client_priv.to_bytes()),
            client_public_key_b64: B64.encode(client_pub.as_bytes()),
            port,
            client_ip: DEFAULT_WG_CLIENT_IP.to_string(),
            device_ip: DEFAULT_WG_DEVICE_IP.to_string(),
        }
    }

    pub fn to_client_config(&self) -> String {
        format!(
            "[Interface]\n\
             PrivateKey = {}\n\
             Address = {}/24\n\
             MTU = {}\n\
             \n\
             [Peer]\n\
             PublicKey = {}\n\
             AllowedIPs = {}/32\n\
             Endpoint = 127.0.0.1:{}\n\
             PersistentKeepalive = 25\n",
            self.client_private_key_b64,
            self.client_ip,
            WIREGUARD_MTU,
            self.server_public_key_b64,
            self.device_ip,
            self.port
        )
    }

    fn decode_server_secret(&self) -> Result<StaticSecret> {
        let bytes = B64
            .decode(&self.server_private_key_b64)
            .map_err(|e| ZeroStoreError::InvalidConfig {
                message: format!("Invalid WireGuard server key base64: {e}"),
            })?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| ZeroStoreError::InvalidConfig {
            message: "WireGuard server key must be 32 bytes".to_string(),
        })?;
        Ok(StaticSecret::from(arr))
    }

    fn decode_client_public(&self) -> Result<PublicKey> {
        let bytes = B64
            .decode(&self.client_public_key_b64)
            .map_err(|e| ZeroStoreError::InvalidConfig {
                message: format!("Invalid WireGuard client public key base64: {e}"),
            })?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| ZeroStoreError::InvalidConfig {
            message: "WireGuard client public key must be 32 bytes".to_string(),
        })?;
        Ok(PublicKey::from(arr))
    }
}

/// Generates a random 32-byte X25519 key without needing a separate `rand_core` dep.
fn rand_core_os_rng() -> impl rand::RngCore + rand::CryptoRng {
    rand::rngs::OsRng
}

pub fn load_or_create_wireguard_keypair(keychain: &dyn KeychainStore) -> Result<WireGuardKeypair> {
    if let Some(raw) = keychain.get_bytes(WIREGUARD_KEYPAIR_KEY.to_string())? {
        if let Ok(kp) = serde_json::from_slice::<WireGuardKeypair>(&raw) {
            return Ok(kp);
        }
    }
    let kp = WireGuardKeypair::generate(DEFAULT_WG_PORT);
    let encoded = serde_json::to_vec(&kp)?;
    keychain.set_bytes(WIREGUARD_KEYPAIR_KEY.to_string(), encoded)?;
    Ok(kp)
}

/// Reflects an IPv4 packet back into the WireGuard `utun` interface for ICMP ping
/// replies (`10.7.0.2` ↔ `10.7.0.1`). TCP traffic targeting `10.7.0.1` is handled
/// by the RFC-compliant `smoltcp` forwarder below instead of naive reflection.
pub fn reflect_ipv4_packet(pkt: &mut [u8]) -> bool {
    if pkt.len() < 20 {
        return false;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return false;
    }

    let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
    let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
    pkt[12..16].copy_from_slice(&dst);
    pkt[16..20].copy_from_slice(&src);

    // Turn ICMP Echo Request (proto=1, type=8) into Echo Reply (type=0) so pings succeed.
    if pkt[9] == 1 && pkt.len() >= ihl + 4 && pkt[ihl] == 8 {
        pkt[ihl] = 0;
        let csum = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let updated = csum.wrapping_add(0x0800);
        let fixed = if updated < csum {
            updated.wrapping_add(1)
        } else {
            updated
        };
        pkt[ihl + 2..ihl + 4].copy_from_slice(&fixed.to_be_bytes());
    }

    true
}

/// Minimal IPv4 TCP header inspector used only to spawn a `smoltcp` listener
/// dynamically when a client initiates a new `SYN` to `10.7.0.1:<dport>`.
fn parse_tcp_syn_dst_port(pkt: &[u8]) -> Option<u16> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    if &pkt[16..20] != [10, 7, 0, 1] {
        return None;
    }
    let flags = pkt[ihl + 13];
    let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
    if !is_syn {
        return None;
    }
    Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]))
}

fn is_ipv4_tcp_to_virtual_device(pkt: &[u8]) -> bool {
    pkt.len() >= 20
        && (pkt[0] >> 4) == 4
        && pkt[9] == 6
        && &pkt[16..20] == [10, 7, 0, 1]
}

/// In-memory IP-layer `smoltcp` device backed by queues drained to/from `boringtun`.
struct TunnelDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl TunnelDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }
}

struct TunnelRxToken(Vec<u8>);

impl RxToken for TunnelRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TunnelTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for TunnelTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for TunnelDevice {
    type RxToken<'a>
        = TunnelRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TunnelTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx_queue
            .pop_front()
            .map(|pkt| (TunnelRxToken(pkt), TunnelTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunnelTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

enum UpstreamEvent {
    Data(Vec<u8>),
    Eof,
    ConnectFailed,
}

struct FlowBridge {
    dport: u16,
    was_active: bool,
    client_eof_sent: bool,
    upstream_eof: bool,
    connect_failed: bool,
    to_upstream: Option<mpsc::Sender<Vec<u8>>>,
    from_upstream: Option<mpsc::Receiver<UpstreamEvent>>,
    pending_send: Vec<u8>,
}

impl FlowBridge {
    fn new_listening(dport: u16) -> Self {
        Self {
            dport,
            was_active: false,
            client_eof_sent: false,
            upstream_eof: false,
            connect_failed: false,
            to_upstream: None,
            from_upstream: None,
            pending_send: Vec::new(),
        }
    }

    fn spawn_upstream(&mut self, wake_tx: mpsc::UnboundedSender<()>, counters: Arc<ProxyCounters>) {
        let (to_up_tx, mut to_up_rx) = mpsc::channel::<Vec<u8>>(32);
        let (from_up_tx, from_up_rx) = mpsc::channel::<UpstreamEvent>(32);
        let dport = self.dport;
        self.to_upstream = Some(to_up_tx);
        self.from_upstream = Some(from_up_rx);

        tokio::spawn(async move {
            let target: SocketAddr = ([127, 0, 0, 1], dport).into();
            let stream = match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    counters.set_error(format!("upstream connect 127.0.0.1:{dport} failed: {e}"));
                    let _ = from_up_tx.send(UpstreamEvent::ConnectFailed).await;
                    let _ = wake_tx.send(());
                    return;
                }
                Err(_) => {
                    counters.set_error(format!("upstream connect 127.0.0.1:{dport} timed out"));
                    let _ = from_up_tx.send(UpstreamEvent::ConnectFailed).await;
                    let _ = wake_tx.send(());
                    return;
                }
            };
            let _ = stream.set_nodelay(true);
            let (mut reader, mut writer) = tokio::io::split(stream);

            let wake_r = wake_tx.clone();
            let read_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) => {
                            let _ = from_up_tx.send(UpstreamEvent::Eof).await;
                            let _ = wake_r.send(());
                            break;
                        }
                        Ok(n) => {
                            if from_up_tx.send(UpstreamEvent::Data(buf[..n].to_vec())).await.is_err() {
                                break;
                            }
                            let _ = wake_r.send(());
                        }
                        Err(_) => {
                            let _ = from_up_tx.send(UpstreamEvent::Eof).await;
                            let _ = wake_r.send(());
                            break;
                        }
                    }
                }
            });

            while let Some(chunk) = to_up_rx.recv().await {
                if writer.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            let _ = read_task.await;
        });
    }
}

fn smol_now(start: StdInstant) -> SmolInstant {
    let elapsed = start.elapsed();
    SmolInstant::from_micros(elapsed.as_micros().min(i64::MAX as u128) as i64)
}

fn has_listener_for_port(
    sockets: &SocketSet<'_>,
    bridges: &HashMap<SocketHandle, FlowBridge>,
    dport: u16,
) -> bool {
    bridges.iter().any(|(handle, bridge)| {
        bridge.dport == dport
            && sockets.get::<tcp::Socket>(*handle).state() == tcp::State::Listen
    })
}

fn ensure_listener(
    sockets: &mut SocketSet<'_>,
    bridges: &mut HashMap<SocketHandle, FlowBridge>,
    dport: u16,
) {
    if has_listener_for_port(sockets, bridges, dport) {
        return;
    }
    let rx = tcp::SocketBuffer::new(vec![0u8; WG_TCP_BUFFER_SIZE]);
    let tx = tcp::SocketBuffer::new(vec![0u8; WG_TCP_BUFFER_SIZE]);
    let mut sock = tcp::Socket::new(rx, tx);
    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
    sock.set_nagle_enabled(false);
    let ep = IpEndpoint::new(IpAddress::v4(10, 7, 0, 1), dport);
    if sock.listen(ep).is_ok() {
        let handle = sockets.add(sock);
        bridges.insert(handle, FlowBridge::new_listening(dport));
    }
}

fn pump_bridges(
    sockets: &mut SocketSet<'_>,
    bridges: &mut HashMap<SocketHandle, FlowBridge>,
    wake_tx: &mpsc::UnboundedSender<()>,
    counters: &Arc<ProxyCounters>,
) {
    let mut recv_tmp = vec![0u8; 16 * 1024];
    let mut to_remove: Vec<SocketHandle> = Vec::new();
    let mut active_count: u64 = 0;

    for (&handle, bridge) in bridges.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(handle);
        let state = sock.state();

        if state != tcp::State::Listen && state != tcp::State::Closed {
            bridge.was_active = true;
            if bridge.to_upstream.is_none() && !bridge.connect_failed {
                bridge.spawn_upstream(wake_tx.clone(), counters.clone());
            }
        }

        // Drain upstream -> pending_send (bounded for backpressure).
        if let Some(rx) = bridge.from_upstream.as_mut() {
            while bridge.pending_send.len() < MAX_PENDING_SEND_BYTES {
                match rx.try_recv() {
                    Ok(UpstreamEvent::Data(bytes)) => {
                        bridge.pending_send.extend_from_slice(&bytes);
                    }
                    Ok(UpstreamEvent::Eof) => {
                        bridge.upstream_eof = true;
                        break;
                    }
                    Ok(UpstreamEvent::ConnectFailed) => {
                        bridge.connect_failed = true;
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        bridge.upstream_eof = true;
                        break;
                    }
                }
            }
        }

        if bridge.connect_failed {
            sock.abort();
            to_remove.push(handle);
            continue;
        }

        // Client -> upstream (only pull when channel has capacity so smoltcp
        // advertises real TCP receive-window backpressure).
        if sock.can_recv() {
            if let Some(tx) = bridge.to_upstream.as_ref() {
                while sock.can_recv() && tx.capacity() > 0 {
                    match sock.recv_slice(&mut recv_tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            if tx.try_send(recv_tmp[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        // Propagate client FIN (CloseWait) to upstream writer half.
        if !bridge.client_eof_sent && state == tcp::State::CloseWait && !sock.can_recv() {
            bridge.to_upstream.take();
            bridge.client_eof_sent = true;
        }

        // Pending upstream bytes -> client via smoltcp.
        if !bridge.pending_send.is_empty() && sock.can_send() {
            if let Ok(sent) = sock.send_slice(&bridge.pending_send) {
                if sent > 0 {
                    bridge.pending_send.drain(..sent);
                }
            }
        }

        // Propagate upstream EOF cleanly after all buffered bytes are queued.
        if bridge.upstream_eof && bridge.pending_send.is_empty() && sock.is_open() {
            sock.close();
        }

        if bridge.was_active && state == tcp::State::Closed {
            to_remove.push(handle);
        } else if state != tcp::State::Listen && state != tcp::State::Closed {
            active_count += 1;
        }
    }

    for handle in to_remove {
        bridges.remove(&handle);
        sockets.remove(handle);
    }
    counters.active_flows.store(active_count, Ordering::Relaxed);
}

async fn flush_tx_packets(
    device: &mut TunnelDevice,
    tunn: &mut Tunn,
    socket: &UdpSocket,
    peer: Option<SocketAddr>,
    enc_buf: &mut [u8],
    counters: &ProxyCounters,
) {
    let Some(peer) = peer else {
        device.tx_queue.clear();
        return;
    };
    while let Some(ip_pkt) = device.tx_queue.pop_front() {
        if let TunnResult::WriteToNetwork(wire) = tunn.encapsulate(&ip_pkt, enc_buf) {
            if socket.send_to(wire, peer).await.is_ok() {
                counters.tx_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Pure-Rust, MIT/BSD-3/0BSD-compatible WireGuard loopback proxy server
/// (`boringtun` + `smoltcp`). Listens on `127.0.0.1:51820` UDP inside ZeroStore
/// so any user worldwide can install the official **WireGuard** App Store app,
/// import `ZeroStore.conf`, and reach `10.7.0.1` services with RFC-compliant
/// TCP segmentation (`MTU = 1280`), ACKs, retransmits, and clean teardown.
pub struct WireGuardLoopbackServer {
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    running: Arc<AtomicBool>,
    bind_addr: Mutex<Option<String>>,
    counters: Arc<ProxyCounters>,
}

impl Default for WireGuardLoopbackServer {
    fn default() -> Self {
        Self::new()
    }
}

impl WireGuardLoopbackServer {
    pub fn new() -> Self {
        Self {
            shutdown_tx: Mutex::new(None),
            running: Arc::new(AtomicBool::new(false)),
            bind_addr: Mutex::new(None),
            counters: Arc::new(ProxyCounters::default()),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> WireGuardProxyStatus {
        let running = self.is_running();
        let bind_addr = self
            .bind_addr
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| format!("127.0.0.1:{DEFAULT_WG_PORT}"));
        self.counters.snapshot(running, bind_addr)
    }

    pub async fn start(&self, keypair: WireGuardKeypair) -> Result<String> {
        if self.is_running() {
            if let Ok(guard) = self.bind_addr.lock() {
                if let Some(addr) = guard.clone() {
                    return Ok(addr);
                }
            }
        }

        let server_secret = keypair.decode_server_secret()?;
        let client_public = keypair.decode_client_public()?;
        let addr_str = format!("127.0.0.1:{}", keypair.port);

        let socket = UdpSocket::bind(&addr_str).await.map_err(|e| {
            let msg = format!("WireGuard proxy failed binding {addr_str}: {e}");
            self.counters.set_error(msg.clone());
            ZeroStoreError::Network { message: msg }
        })?;
        let local_addr = socket
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| addr_str.clone());

        self.counters.reset();
        let mut tunn = Tunn::new(server_secret, client_public, None, Some(25), 0, None);

        let (tx, mut rx) = watch::channel(false);
        if let Ok(mut guard) = self.shutdown_tx.lock() {
            *guard = Some(tx);
        }
        if let Ok(mut guard) = self.bind_addr.lock() {
            *guard = Some(local_addr.clone());
        }
        self.running.store(true, Ordering::SeqCst);

        let running_flag = self.running.clone();
        let counters = self.counters.clone();

        tokio::spawn(async move {
            let start = StdInstant::now();
            let mut device = TunnelDevice::new(WIREGUARD_MTU);
            let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
            iface_cfg.random_seed = rand::random();
            let mut iface = Interface::new(iface_cfg, &mut device, smol_now(start));
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 7, 0, 1), 24));
            });
            iface.set_any_ip(true);

            let mut sockets = SocketSet::new(vec![]);
            let mut bridges: HashMap<SocketHandle, FlowBridge> = HashMap::new();
            let (wake_tx, mut wake_rx) = mpsc::unbounded_channel::<()>();

            let mut udp_buf = vec![0u8; 4096];
            let mut dec_buf = vec![0u8; 4096];
            let mut enc_buf = vec![0u8; 4096];
            let mut last_peer: Option<SocketAddr> = None;

            loop {
                let now = smol_now(start);
                iface.poll(now, &mut device, &mut sockets);
                pump_bridges(&mut sockets, &mut bridges, &wake_tx, &counters);
                iface.poll(smol_now(start), &mut device, &mut sockets);
                flush_tx_packets(&mut device, &mut tunn, &socket, last_peer, &mut enc_buf, &counters)
                    .await;

                let wait_dur = iface
                    .poll_delay(smol_now(start), &sockets)
                    .map(|d| Duration::from_micros(d.total_micros()).min(Duration::from_millis(25)))
                    .unwrap_or_else(|| {
                        if counters.active_flows.load(Ordering::Relaxed) > 0 {
                            Duration::from_millis(5)
                        } else {
                            Duration::from_millis(250)
                        }
                    });

                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    _ = wake_rx.recv() => {
                        // Drain queued wakeups without stalling.
                        while wake_rx.try_recv().is_ok() {}
                    }
                    recv = socket.recv_from(&mut udp_buf) => {
                        let Ok((n, peer)) = recv else {
                            counters.set_error("UDP socket closed by iOS suspension".to_string());
                            break;
                        };
                        last_peer = Some(peer);
                        counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                        counters
                            .last_peer_seen_epoch
                            .store(Utc::now().timestamp(), Ordering::Relaxed);

                        match tunn.decapsulate(Some(peer.ip()), &udp_buf[..n], &mut dec_buf) {
                            TunnResult::WriteToNetwork(data) => {
                                if data.first() == Some(&2) {
                                    counters.handshakes.fetch_add(1, Ordering::Relaxed);
                                }
                                if socket.send_to(data, peer).await.is_ok() {
                                    counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                                }
                                while let TunnResult::WriteToNetwork(more) =
                                    tunn.decapsulate(Some(peer.ip()), &[], &mut dec_buf)
                                {
                                    if more.first() == Some(&2) {
                                        counters.handshakes.fetch_add(1, Ordering::Relaxed);
                                    }
                                    if socket.send_to(more, peer).await.is_ok() {
                                        counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            TunnResult::WriteToTunnelV4(pkt, _) => {
                                if is_ipv4_tcp_to_virtual_device(pkt) {
                                    if let Some(dport) = parse_tcp_syn_dst_port(pkt) {
                                        ensure_listener(&mut sockets, &mut bridges, dport);
                                    }
                                    device.rx_queue.push_back(pkt.to_vec());
                                } else {
                                    let len = pkt.len();
                                    if reflect_ipv4_packet(&mut dec_buf[..len]) {
                                        if let TunnResult::WriteToNetwork(reply) =
                                            tunn.encapsulate(&dec_buf[..len], &mut enc_buf)
                                        {
                                            if socket.send_to(reply, peer).await.is_ok() {
                                                counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                }
                            }
                            TunnResult::WriteToTunnelV6(_, _) | TunnResult::Done => {}
                            TunnResult::Err(err) => {
                                counters.set_error(format!("WireGuard decapsulate error: {err:?}"));
                            }
                        }
                    }
                    _ = tokio::time::sleep(wait_dur) => {
                        if let Some(peer) = last_peer {
                            if let TunnResult::WriteToNetwork(data) = tunn.update_timers(&mut enc_buf) {
                                if socket.send_to(data, peer).await.is_ok() {
                                    counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }

            counters.active_flows.store(0, Ordering::Relaxed);
            running_flag.store(false, Ordering::SeqCst);
        });

        Ok(local_addr)
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.shutdown_tx.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
        self.running.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::keychain::MemoryKeychainStore;

    fn ipv4_checksum(header: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < header.len() {
            sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
            i += 2;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn generates_persisted_wireguard_config_without_routing_all_traffic() {
        let kc = MemoryKeychainStore::new();
        let kp1 = load_or_create_wireguard_keypair(&kc).unwrap();
        let kp2 = load_or_create_wireguard_keypair(&kc).unwrap();
        assert_eq!(kp1, kp2, "keypair must stay stable across launches");

        let conf = kp1.to_client_config();
        assert!(conf.contains(&format!("PrivateKey = {}", kp1.client_private_key_b64)));
        assert!(conf.contains(&format!("PublicKey = {}", kp1.server_public_key_b64)));
        assert!(conf.contains("Address = 10.7.0.2/24"));
        assert!(conf.contains("AllowedIPs = 10.7.0.1/32"));
        assert!(conf.contains("MTU = 1280"));
        assert!(conf.contains("Endpoint = 127.0.0.1:51820"));
        assert!(!conf.contains("0.0.0.0/0"), "must not intercept general internet traffic");
    }

    #[test]
    fn reflects_icmp_echo_request_into_reply() {
        let mut pkt = vec![
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00,
            10, 7, 0, 2,
            10, 7, 0, 1,
            0x08, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01,
        ];
        let icmp_csum = ipv4_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());

        assert!(reflect_ipv4_packet(&mut pkt));
        assert_eq!(pkt[20], 0, "must become Echo Reply (type 0)");
        assert_eq!(ipv4_checksum(&pkt[20..]), 0, "ICMP checksum must remain valid");
    }

    #[test]
    fn parses_tcp_syn_destination_port() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 7, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 7, 0, 1]);
        pkt[22..24].copy_from_slice(&62078u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02; // SYN only
        assert_eq!(parse_tcp_syn_dst_port(&pkt), Some(62078));

        pkt[33] = 0x12; // SYN+ACK must NOT spawn a new listener
        assert_eq!(parse_tcp_syn_dst_port(&pkt), None);

        pkt[33] = 0x02;
        pkt[19] = 9; // non-10.7.0.1 destination
        assert_eq!(parse_tcp_syn_dst_port(&pkt), None);
    }

    #[tokio::test]
    async fn wireguard_server_completes_handshake_and_relays_64kib_tcp_over_mtu_1280() {
        // Real echo server on 127.0.0.1:<port> simulating lockdownd/AFC payloads.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match s.read(&mut buf).await.unwrap() {
                    0 => break,
                    n => s.write_all(&buf[..n]).await.unwrap(),
                }
            }
            let _ = s.shutdown().await;
        });

        let mut kp = WireGuardKeypair::generate(0);
        let server = WireGuardLoopbackServer::new();
        let addr_str = server.start(kp.clone()).await.unwrap();
        let server_addr: SocketAddr = addr_str.parse().unwrap();
        kp.port = server_addr.port();

        // Real boringtun + smoltcp client talking to 10.7.0.1:<echo_port>.
        let client_secret = StaticSecret::from(
            <[u8; 32]>::try_from(B64.decode(&kp.client_private_key_b64).unwrap()).unwrap(),
        );
        let server_pub = PublicKey::from(
            <[u8; 32]>::try_from(B64.decode(&kp.server_public_key_b64).unwrap()).unwrap(),
        );
        let mut client_tunn = Tunn::new(client_secret, server_pub, None, None, 1, None);
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut enc = vec![0u8; 4096];
        let mut dec = vec![0u8; 4096];
        let mut rx_buf = vec![0u8; 4096];

        // 1. Handshake
        let TunnResult::WriteToNetwork(init_bytes) =
            client_tunn.format_handshake_initiation(&mut enc, false)
        else {
            panic!("expected handshake initiation");
        };
        client_sock.send_to(init_bytes, server_addr).await.unwrap();
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(3), client_sock.recv_from(&mut rx_buf))
                .await
                .expect("handshake response timeout")
                .unwrap();
        if let TunnResult::WriteToNetwork(keepalive) =
            client_tunn.decapsulate(Some(server_addr.ip()), &rx_buf[..n], &mut dec)
        {
            client_sock.send_to(keepalive, server_addr).await.unwrap();
        }

        // 2. Full 64 KiB bidirectional TCP stream over MTU=1280
        let start = StdInstant::now();
        let mut cdev = TunnelDevice::new(WIREGUARD_MTU);
        let mut ccfg = IfaceConfig::new(HardwareAddress::Ip);
        ccfg.random_seed = 42;
        let mut ciface = Interface::new(ccfg, &mut cdev, smol_now(start));
        ciface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 7, 0, 2), 24));
        });
        let mut csockets = SocketSet::new(vec![]);
        let csock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; WG_TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0u8; WG_TCP_BUFFER_SIZE]),
        );
        let ch = csockets.add(csock);
        csockets
            .get_mut::<tcp::Socket>(ch)
            .connect(
                ciface.context(),
                IpEndpoint::new(IpAddress::v4(10, 7, 0, 1), echo_port),
                50123,
            )
            .unwrap();

        let expected: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut sent = 0usize;
        let mut received = Vec::with_capacity(expected.len());
        let mut closed_sent = false;
        let mut tmp = vec![0u8; 8192];

        let deadline = StdInstant::now() + Duration::from_secs(10);
        while StdInstant::now() < deadline {
            ciface.poll(smol_now(start), &mut cdev, &mut csockets);
            {
                let s = csockets.get_mut::<tcp::Socket>(ch);
                if s.can_send() && sent < expected.len() {
                    if let Ok(k) = s.send_slice(&expected[sent..]) {
                        sent += k;
                    }
                }
                if sent == expected.len() && !closed_sent && received.len() == expected.len() {
                    s.close();
                    closed_sent = true;
                }
                while s.can_recv() {
                    match s.recv_slice(&mut tmp) {
                        Ok(0) => break,
                        Ok(k) => received.extend_from_slice(&tmp[..k]),
                        Err(_) => break,
                    }
                }
                if closed_sent && s.state() == tcp::State::Closed {
                    break;
                }
            }
            ciface.poll(smol_now(start), &mut cdev, &mut csockets);

            while let Some(ip_pkt) = cdev.tx_queue.pop_front() {
                assert!(
                    ip_pkt.len() <= WIREGUARD_MTU,
                    "client packet {} exceeded MTU {}",
                    ip_pkt.len(),
                    WIREGUARD_MTU
                );
                if let TunnResult::WriteToNetwork(wire) = client_tunn.encapsulate(&ip_pkt, &mut enc)
                {
                    client_sock.send_to(wire, server_addr).await.unwrap();
                }
            }

            if let Ok(Ok((rn, _))) =
                tokio::time::timeout(Duration::from_millis(20), client_sock.recv_from(&mut rx_buf))
                    .await
            {
                if let TunnResult::WriteToTunnelV4(ip_pkt, _) =
                    client_tunn.decapsulate(Some(server_addr.ip()), &rx_buf[..rn], &mut dec)
                {
                    assert!(
                        ip_pkt.len() <= WIREGUARD_MTU,
                        "server packet {} exceeded MTU {}",
                        ip_pkt.len(),
                        WIREGUARD_MTU
                    );
                    cdev.rx_queue.push_back(ip_pkt.to_vec());
                }
            }
        }

        assert_eq!(received.len(), expected.len(), "expected full 64 KiB echoed back");
        assert_eq!(received, expected, "echoed bytes mismatch");
        echo_task.await.unwrap();

        let status = server.status();
        assert!(status.running);
        assert!(status.handshakes >= 1, "expected handshake count >= 1, got {:?}", status);
        assert!(status.rx_packets > 0);
        assert!(status.tx_packets > 0);
        assert!(status.last_peer_seen_epoch.is_some());

        server.stop();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!server.is_running());
    }
}
