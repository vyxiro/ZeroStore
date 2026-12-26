use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::auth::keychain::KeychainStore;
use crate::error::{Result, ZeroStoreError};

pub const WIREGUARD_KEYPAIR_KEY: &str = "zerostore.wireguard.keypair.v1";
pub const DEFAULT_WG_PORT: u16 = 51820;
pub const DEFAULT_WG_CLIENT_IP: &str = "10.7.0.2";
pub const DEFAULT_WG_DEVICE_IP: &str = "10.7.0.1";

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
             Address = {}/32\n\
             MTU = 1280\n\
             \n\
             [Peer]\n\
             PublicKey = {}\n\
             AllowedIPs = {}/32\n\
             Endpoint = 127.0.0.1:{}\n\
             PersistentKeepalive = 25\n",
            self.client_private_key_b64,
            self.client_ip,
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

/// Reflects an IPv4 packet back into the WireGuard `utun` interface so traffic sent to
/// `10.7.0.1:<port>` loops back into iOS's own `10.7.0.2:<port>` sockets (`lockdownd`,
/// `RemotePairing`, etc.) without needing `NetworkExtension` entitlements or LocalDevVPN.
///
/// Swapping `src_ip` and `dst_ip` preserves both IPv4 header and TCP/UDP pseudo-header
/// one's-complement checksums identically (`a + b == b + a`). For ICMP Echo Request (`type 8`),
/// rewrites it to Echo Reply (`type 0`) and updates the ICMP checksum.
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

    // Swap IPv4 source (bytes 12..16) and destination (bytes 16..20).
    let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
    let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
    pkt[12..16].copy_from_slice(&dst);
    pkt[16..20].copy_from_slice(&src);

    // Turn ICMP Echo Request (proto=1, type=8) into Echo Reply (type=0) so pings succeed.
    if pkt[9] == 1 && pkt.len() >= ihl + 4 && pkt[ihl] == 8 {
        pkt[ihl] = 0;
        // Adjust ICMP checksum incrementally for type change 0x0800 -> 0x0000.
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

/// Pure-Rust, MIT/BSD-3-compatible WireGuard loopback proxy server (`EMProxy` replacement).
/// Listens on `127.0.0.1:51820` UDP inside ZeroStore so any user worldwide can install the
/// official **WireGuard** app from the App Store, import `ZeroStore.conf`, and refresh apps
/// on-device without LocalDevVPN or a paid Apple Developer account.
pub struct WireGuardLoopbackServer {
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    running: Arc<AtomicBool>,
    bind_addr: Mutex<Option<String>>,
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
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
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
            ZeroStoreError::Network {
                message: format!("WireGuard proxy failed binding {addr_str}: {e}"),
            }
        })?;
        let local_addr = socket
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| addr_str.clone());

        let mut tunn = Tunn::new(
            server_secret,
            client_public,
            None,
            Some(25),
            0,
            None,
        );

        let (tx, mut rx) = watch::channel(false);
        if let Ok(mut guard) = self.shutdown_tx.lock() {
            *guard = Some(tx);
        }
        if let Ok(mut guard) = self.bind_addr.lock() {
            *guard = Some(local_addr.clone());
        }
        self.running.store(true, Ordering::SeqCst);

        let running_flag = self.running.clone();
        tokio::spawn(async move {
            let mut udp_buf = vec![0u8; 4096];
            let mut dec_buf = vec![0u8; 4096];
            let mut enc_buf = vec![0u8; 4096];
            let mut last_peer: Option<SocketAddr> = None;
            let mut ticker = tokio::time::interval(Duration::from_millis(250));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    recv = socket.recv_from(&mut udp_buf) => {
                        let Ok((n, peer)) = recv else {
                            // Socket reclaimed by iOS suspension; exit so foreground resume rebinds.
                            break;
                        };
                        last_peer = Some(peer);

                        match tunn.decapsulate(Some(peer.ip()), &udp_buf[..n], &mut dec_buf) {
                            TunnResult::WriteToNetwork(data) => {
                                let _ = socket.send_to(data, peer).await;
                                // Drain any queued encrypted packets (e.g. handshake follow-ups).
                                while let TunnResult::WriteToNetwork(more) =
                                    tunn.decapsulate(Some(peer.ip()), &[], &mut dec_buf)
                                {
                                    let _ = socket.send_to(more, peer).await;
                                }
                            }
                            TunnResult::WriteToTunnelV4(pkt, _) => {
                                if reflect_ipv4_packet(pkt) {
                                    if let TunnResult::WriteToNetwork(reply) =
                                        tunn.encapsulate(pkt, &mut enc_buf)
                                    {
                                        let _ = socket.send_to(reply, peer).await;
                                    }
                                }
                            }
                            TunnResult::WriteToTunnelV6(_, _) | TunnResult::Done | TunnResult::Err(_) => {}
                        }
                    }
                    _ = ticker.tick() => {
                        if let Some(peer) = last_peer {
                            if let TunnResult::WriteToNetwork(data) =
                                tunn.update_timers(&mut enc_buf)
                            {
                                let _ = socket.send_to(data, peer).await;
                            }
                        }
                    }
                }
            }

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
        assert!(conf.contains("Address = 10.7.0.2/32"));
        assert!(conf.contains("AllowedIPs = 10.7.0.1/32"));
        assert!(conf.contains("Endpoint = 127.0.0.1:51820"));
        assert!(!conf.contains("0.0.0.0/0"), "must not intercept general internet traffic");
    }

    #[test]
    fn reflects_ipv4_swapping_ips_and_preserving_checksum() {
        let mut pkt = vec![
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
            10, 7, 0, 2, // src
            10, 7, 0, 1, // dst
            0xd4, 0x31, 0xf2, 0x7e, // src port, dst port 62078
            0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ];
        let csum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());

        assert!(reflect_ipv4_packet(&mut pkt));
        assert_eq!(&pkt[12..16], &[10, 7, 0, 1]);
        assert_eq!(&pkt[16..20], &[10, 7, 0, 2]);
        assert_eq!(ipv4_checksum(&pkt[..20]), 0, "swapping IPs must keep checksum valid");

        // Reject IPv6
        let mut v6 = vec![0x60u8; 40];
        assert!(!reflect_ipv4_packet(&mut v6));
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

    #[tokio::test]
    async fn wireguard_server_completes_handshake_and_reflects_packet() {
        let mut kp = WireGuardKeypair::generate(0);
        let server = WireGuardLoopbackServer::new();
        let addr_str = server.start(kp.clone()).await.unwrap();
        assert!(server.is_running());
        let server_addr: SocketAddr = addr_str.parse().unwrap();
        kp.port = server_addr.port();

        // Build a client WireGuard tunnel pointing at our loopback server.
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

        // Initiate handshake
        let hs = client_tunn.format_handshake_initiation(&mut enc, false);
        let TunnResult::WriteToNetwork(init_bytes) = hs else {
            panic!("expected handshake initiation");
        };
        client_sock.send_to(init_bytes, server_addr).await.unwrap();

        // Receive handshake response
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), client_sock.recv_from(&mut rx_buf))
            .await
            .expect("handshake response timeout")
            .unwrap();
        let res = client_tunn.decapsulate(Some(server_addr.ip()), &rx_buf[..n], &mut dec);
        if let TunnResult::WriteToNetwork(keepalive) = res {
            client_sock.send_to(keepalive, server_addr).await.unwrap();
        }

        // Send an IPv4 packet from 10.7.0.2 -> 10.7.0.1 and expect reflected 10.7.0.1 -> 10.7.0.2
        let mut test_pkt = vec![
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
            10, 7, 0, 2, 10, 7, 0, 1,
            0xd4, 0x31, 0xf2, 0x7e, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ];
        let csum = ipv4_checksum(&test_pkt[..20]);
        test_pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        let TunnResult::WriteToNetwork(data_pkt) = client_tunn.encapsulate(&test_pkt, &mut enc) else {
            panic!("expected encapsulated packet");
        };
        client_sock.send_to(data_pkt, server_addr).await.unwrap();

        let (rn, _) = tokio::time::timeout(Duration::from_secs(3), client_sock.recv_from(&mut rx_buf))
            .await
            .expect("reflected packet timeout")
            .unwrap();
        let TunnResult::WriteToTunnelV4(reflected, _) =
            client_tunn.decapsulate(Some(server_addr.ip()), &rx_buf[..rn], &mut dec)
        else {
            panic!("expected reflected IPv4 packet");
        };
        assert_eq!(&reflected[12..16], &[10, 7, 0, 1]);
        assert_eq!(&reflected[16..20], &[10, 7, 0, 2]);

        server.stop();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!server.is_running());
    }
}
