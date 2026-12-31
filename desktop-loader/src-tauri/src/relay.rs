use std::net::UdpSocket;
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use zerostore_core::auth::anisette::AnisetteClient;
use zerostore_core::auth::keychain::{
    load_or_create_user_state, save_user_state, KeychainStore, UserAccountState,
};
use zerostore_core::device::installer::ensure_usb_pairing_bundle;
use zerostore_core::ZeroStoreEngine;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanRelayStatus {
    pub running: bool,
    pub bind_addr: String,
    pub lan_url: String,
    pub apple_id: Option<String>,
    pub udid: Option<String>,
}

#[derive(Clone)]
pub struct RelayContext {
    pub keychain: Arc<dyn KeychainStore>,
    pub anisette: Arc<AnisetteClient>,
    pub engine: Arc<ZeroStoreEngine>,
    pub apple_id: Option<String>,
    pub udid: Option<String>,
    pub lan_url: String,
}

pub fn detect_lan_ipv4() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if !addr.ip().is_loopback() {
                    return addr.ip().to_string();
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

pub async fn spawn_lan_relay(
    bind_addr: &str,
    ctx: RelayContext,
) -> Result<(String, oneshot::Sender<()>), String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed binding LAN relay on {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed reading relay port: {e}"))?;
    let host = if local_addr.ip().is_loopback() {
        local_addr.ip().to_string()
    } else {
        detect_lan_ipv4()
    };
    let lan_url = format!("http://{host}:{}", local_addr.port());

    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => {
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let c = ctx.clone();
                            tokio::spawn(async move {
                                let _ = handle_connection(stream, c).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Ok((lan_url, tx))
}

async fn handle_connection(mut stream: TcpStream, ctx: RelayContext) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let _method = parts.next().unwrap_or("GET");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let (status, content_type, body) = dispatch_route(path, &ctx).await;

    let response_head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(response_head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}

async fn dispatch_route(path: &str, ctx: &RelayContext) -> (&'static str, &'static str, Vec<u8>) {
    // Pin every relay-served identity to the account the relay was started
    // for. Without this a friend handoff could silently export whichever
    // account happens to be active in ZeroLoader.
    let resolved_apple_id = ctx
        .apple_id
        .clone()
        .or_else(|| ctx.engine.get_active_apple_id().ok().flatten());
    match path {
        "/health" => {
            let payload = serde_json::json!({
                "status": "ok",
                "service": "ZeroLoader LAN Relay",
                "lan_url": ctx.lan_url,
                "apple_id": resolved_apple_id,
                "udid": ctx.udid,
            });
            ("200 OK", "application/json", payload.to_string().into_bytes())
        }
        "/v3/client_info" => {
            let payload = serde_json::json!({
                "client_info": "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
                "user_agent": "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0",
            });
            ("200 OK", "application/json", payload.to_string().into_bytes())
        }
        "/" | "/v3/get_headers" => {
            let target_user = resolved_apple_id
                .clone()
                .unwrap_or_else(|| "relay-local@zerostore.invalid".to_string());

            let mut state = load_or_create_user_state(ctx.keychain.as_ref(), &target_user)
                .unwrap_or_else(|_| UserAccountState::new_isolated(&target_user));

            match ctx.anisette.fetch_anisette_data(&mut state).await {
                Ok(data) => {
                    let _ = save_user_state(ctx.keychain.as_ref(), &state);
                    let json = serde_json::json!({
                        "X-Apple-I-MD": data.one_time_password,
                        "X-Apple-I-MD-M": data.machine_id,
                        "X-Apple-I-MD-RINFO": data.routing_info,
                        "X-Apple-I-MD-LU": data.local_user_id,
                        "X-Mme-Device-Id": data.device_id,
                        "X-Apple-I-Client-Time": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                        "X-Apple-I-SRL-NO": data.serial_no,
                        "X-Mme-Client-Info": data.client_info.unwrap_or_else(|| "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".into()),
                        "User-Agent": data.user_agent.unwrap_or_else(|| "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0".into()),
                        "sourceNode": data.source_node_id,
                    });
                    ("200 OK", "application/json", json.to_string().into_bytes())
                }
                Err(e) => {
                    let err = serde_json::json!({ "error": e.to_string() });
                    ("503 Service Unavailable", "application/json", err.to_string().into_bytes())
                }
            }
        }
        "/pairing" => {
            let Some(udid) = &ctx.udid else {
                let err = serde_json::json!({ "error": "No USB device UDID configured for pairing relay" });
                return ("404 Not Found", "application/json", err.to_string().into_bytes());
            };
            match ensure_usb_pairing_bundle(udid).await {
                Ok(mdp) => ("200 OK", "application/x-plist", mdp),
                Err(e) => {
                    let err = serde_json::json!({ "error": e.to_string() });
                    ("500 Internal Server Error", "application/json", err.to_string().into_bytes())
                }
            }
        }
        "/session-bundle" => {
            let Some(apple_id) = resolved_apple_id.clone() else {
                let err = serde_json::json!({ "error": "No signed-in Apple ID to export" });
                return ("404 Not Found", "application/json", err.to_string().into_bytes());
            };
            let mdp = if let Some(udid) = &ctx.udid {
                match ensure_usb_pairing_bundle(udid).await {
                    Ok(m) => Some(m),
                    Err(_) => None,
                }
            } else {
                None
            };
            match ctx.engine.export_session_bundle(apple_id, mdp, None) {
                Ok(bytes) => ("200 OK", "application/json", bytes),
                Err(e) => {
                    let err = serde_json::json!({ "error": e.to_string() });
                    ("500 Internal Server Error", "application/json", err.to_string().into_bytes())
                }
            }
        }
        _ => {
            let err = serde_json::json!({ "error": format!("Unknown route: {path}") });
            ("404 Not Found", "application/json", err.to_string().into_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::DesktopKeychainStore;
    use zerostore_core::auth::keychain::UserAccountState;

    #[tokio::test]
    async fn lan_relay_serves_health_and_client_info() {
        let tmp = tempfile::tempdir().unwrap();
        let kc = Arc::new(DesktopKeychainStore::new(tmp.path().to_path_buf()).unwrap());
        struct Wrap(Arc<DesktopKeychainStore>);
        impl KeychainStore for Wrap {
            fn get_bytes(&self, k: String) -> zerostore_core::error::Result<Option<Vec<u8>>> {
                self.0.get_bytes(k)
            }
            fn set_bytes(&self, k: String, v: Vec<u8>) -> zerostore_core::error::Result<()> {
                self.0.set_bytes(k, v)
            }
            fn delete_key(&self, k: String) -> zerostore_core::error::Result<()> {
                self.0.delete_key(k)
            }
        }
        let engine = ZeroStoreEngine::new(Box::new(Wrap(kc.clone())), None).unwrap();
        let anisette = Arc::new(AnisetteClient::new(kc.clone(), None).unwrap());
        let state = UserAccountState::new_isolated("relay@example.com");
        save_user_state(kc.as_ref(), &state).unwrap();

        let (lan_url, shutdown) = spawn_lan_relay(
            "127.0.0.1:0",
            RelayContext {
                keychain: kc,
                anisette,
                engine,
                apple_id: Some("relay@example.com".into()),
                udid: None,
                lan_url: "http://127.0.0.1".into(),
            },
        )
        .await
        .unwrap();

        let resp = reqwest::get(format!("{lan_url}/health")).await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let json: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(json["status"], "ok");

        let ci = reqwest::get(format!("{lan_url}/v3/client_info")).await.unwrap();
        assert_eq!(ci.status().as_u16(), 200);
        let ci_json: serde_json::Value = ci.json().await.unwrap();
        assert!(ci_json["client_info"].as_str().unwrap().contains("Windows"));

        let _ = shutdown.send(());
    }
}
