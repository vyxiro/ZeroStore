use std::io::Cursor;
use std::sync::Arc;

use chrono::Utc;
use rand::rngs::OsRng;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use x509_parser::prelude::*;

use crate::auth::anisette::{build_apple_http_client, AnisetteClient};
use crate::auth::grandslam::GS_APP_XCODE;
use crate::auth::keychain::{load_or_create_user_state, save_user_state, KeychainStore};
use crate::error::{Result, ZeroStoreError};

const PROTOCOL_VERSION: &str = "QH65B2";
const CLIENT_ID_XCODE: &str = "XABBG36SBA";

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct DeveloperTeam {
    pub team_id: String,
    pub name: String,
    pub team_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct AppIdRecord {
    pub app_id_id: String,
    pub identifier: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct DevelopmentCertificate {
    pub cert_pem: String,
    pub key_pem: String,
    pub serial: String,
    pub team_id: String,
    pub expiry_epoch: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct ProvisioningBundle {
    pub team_id: String,
    pub bundle_id: String,
    pub profile_data: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
    pub reused_cached_cert: bool,
}

/// Client for Apple Developer Portal (`developerservices2.apple.com/services/QH65B2/...`).
///
/// Caches the 365-day Development Certificate + private key in the user's Keychain so routine
/// 7-day app refreshes only renew `.mobileprovision` profiles without triggering full GrandSlam
/// logins or revoking/re-issuing certificates.
pub struct DeveloperPortalClient {
    http: reqwest::Client,
    anisette: Arc<AnisetteClient>,
    keychain: Arc<dyn KeychainStore>,
}

impl DeveloperPortalClient {
    pub fn new(anisette: Arc<AnisetteClient>, keychain: Arc<dyn KeychainStore>) -> Result<Self> {
        let http = build_apple_http_client(25)?;
        Ok(Self {
            http,
            anisette,
            keychain,
        })
    }

    pub async fn list_teams(&self, apple_id: &str) -> Result<Vec<DeveloperTeam>> {
        let resp = self
            .post_portal(apple_id, "listTeams.action", plist::Dictionary::new())
            .await?;

        let teams_arr = resp
            .get("teams")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -1,
                message: "No 'teams' array in listTeams response".to_string(),
            })?;

        let mut teams = Vec::new();
        for item in teams_arr {
            if let Some(d) = item.as_dictionary() {
                let team_id = d
                    .get("teamId")
                    .and_then(|v| v.as_string())
                    .unwrap_or_default()
                    .to_string();
                let name = d
                    .get("name")
                    .and_then(|v| v.as_string())
                    .unwrap_or("Personal Team")
                    .to_string();
                let team_type = d
                    .get("type")
                    .and_then(|v| v.as_string())
                    .unwrap_or("Individual")
                    .to_string();
                if !team_id.is_empty() {
                    teams.push(DeveloperTeam {
                        team_id,
                        name,
                        team_type,
                    });
                }
            }
        }
        Ok(teams)
    }

    pub async fn ensure_device_registered(
        &self,
        apple_id: &str,
        team_id: &str,
        udid: &str,
        device_name: &str,
    ) -> Result<()> {
        let mut params = plist::Dictionary::new();
        params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        let list_resp = self
            .post_portal(apple_id, "ios/listDevices.action", params)
            .await?;

        let already_registered = list_resp
            .get("devices")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter().any(|d| {
                    d.as_dictionary()
                        .and_then(|dict| dict.get("deviceNumber"))
                        .and_then(|v| v.as_string())
                        .map(|n| n.eq_ignore_ascii_case(udid))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

        if already_registered {
            return Ok(());
        }

        let mut add_params = plist::Dictionary::new();
        add_params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        add_params.insert("deviceNumber".into(), plist::Value::String(udid.to_string()));
        add_params.insert(
            "name".into(),
            plist::Value::String(device_name.to_string()),
        );
        self.post_portal(apple_id, "ios/addDevice.action", add_params)
            .await?;
        Ok(())
    }

    pub async fn ensure_app_id(
        &self,
        apple_id: &str,
        team_id: &str,
        bundle_id: &str,
        app_name: &str,
    ) -> Result<AppIdRecord> {
        let mut list_params = plist::Dictionary::new();
        list_params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        let list_resp = self
            .post_portal(apple_id, "ios/listAppIds.action", list_params)
            .await?;

        if let Some(arr) = list_resp.get("appIds").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(d) = item.as_dictionary() {
                    let ident = d
                        .get("identifier")
                        .and_then(|v| v.as_string())
                        .unwrap_or_default();
                    if ident == bundle_id {
                        let app_id_id = d
                            .get("appIdId")
                            .and_then(|v| v.as_string())
                            .unwrap_or_default()
                            .to_string();
                        let name = d
                            .get("name")
                            .and_then(|v| v.as_string())
                            .unwrap_or(app_name)
                            .to_string();
                        return Ok(AppIdRecord {
                            app_id_id,
                            identifier: ident.to_string(),
                            name,
                        });
                    }
                }
            }
        }

        let mut add_params = plist::Dictionary::new();
        add_params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        add_params.insert(
            "identifier".into(),
            plist::Value::String(bundle_id.to_string()),
        );
        add_params.insert(
            "name".into(),
            plist::Value::String(sanitize_app_name(app_name)),
        );
        let add_resp = self
            .post_portal(apple_id, "ios/addAppId.action", add_params)
            .await?;

        let app_id_dict = add_resp
            .get("appId")
            .and_then(|v| v.as_dictionary())
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -2,
                message: "Missing 'appId' in addAppId response".to_string(),
            })?;

        Ok(AppIdRecord {
            app_id_id: app_id_dict
                .get("appIdId")
                .and_then(|v| v.as_string())
                .unwrap_or_default()
                .to_string(),
            identifier: bundle_id.to_string(),
            name: app_name.to_string(),
        })
    }

    /// Returns a valid cached 365-day certificate from Keychain if present, or requests a new
    /// RSA-2048 certificate via `submitDevelopmentCSR.action` and caches it for 365 days.
    pub async fn ensure_development_certificate(
        &self,
        apple_id: &str,
        team_id: &str,
    ) -> Result<(DevelopmentCertificate, bool)> {
        let now = Utc::now().timestamp();
        let mut state = load_or_create_user_state(self.keychain.as_ref(), apple_id)?;

        if state.has_valid_cached_cert(team_id, now) {
            return Ok((
                DevelopmentCertificate {
                    cert_pem: state.cached_cert_pem.clone().unwrap(),
                    key_pem: state.cached_key_pem.clone().unwrap(),
                    serial: state.cert_serial.clone().unwrap_or_default(),
                    team_id: team_id.to_string(),
                    expiry_epoch: state.cert_expiry_epoch.unwrap_or(now + 365 * 86_400),
                },
                true,
            ));
        }

        // Generate 2048-bit RSA keypair & CSR
        let (key_pem, csr_pem) = generate_rsa_csr("ZeroStore")?;

        // Check existing certs; revoke ZeroStore-owned certs on free accounts to avoid slot limits
        let mut list_params = plist::Dictionary::new();
        list_params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        if let Ok(certs_resp) = self
            .post_portal(apple_id, "ios/listAllDevelopmentCerts.action", list_params)
            .await
        {
            if let Some(certs) = certs_resp.get("certificates").and_then(|v| v.as_array()) {
                for cert in certs {
                    if let Some(d) = cert.as_dictionary() {
                        let machine_name = d
                            .get("machineName")
                            .and_then(|v| v.as_string())
                            .unwrap_or_default();
                        let serial = d
                            .get("serialNumber")
                            .and_then(|v| v.as_string())
                            .unwrap_or_default();
                        if machine_name == "ZeroStore" && !serial.is_empty() {
                            let mut rev_params = plist::Dictionary::new();
                            rev_params
                                .insert("teamId".into(), plist::Value::String(team_id.to_string()));
                            rev_params.insert(
                                "serialNumber".into(),
                                plist::Value::String(serial.to_string()),
                            );
                            let _ = self
                                .post_portal(
                                    apple_id,
                                    "ios/revokeDevelopmentCert.action",
                                    rev_params,
                                )
                                .await;
                        }
                    }
                }
            }
        }

        let mut csr_params = plist::Dictionary::new();
        csr_params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        csr_params.insert("csrContent".into(), plist::Value::String(csr_pem));
        csr_params.insert(
            "machineId".into(),
            plist::Value::String(state.device_id.clone()),
        );
        csr_params.insert(
            "machineName".into(),
            plist::Value::String("ZeroStore".to_string()),
        );

        let submit_resp = self
            .post_portal(apple_id, "ios/submitDevelopmentCSR.action", csr_params)
            .await?;

        let cert_dict = submit_resp
            .get("certRequest")
            .and_then(|v| v.as_dictionary())
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -3,
                message: "Missing 'certRequest' in submitDevelopmentCSR response".to_string(),
            })?;

        let cert_der = cert_dict
            .get("certContent")
            .and_then(|v| v.as_data())
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -4,
                message: "Missing 'certContent' DER bytes from Apple".to_string(),
            })?;

        let (serial, expiry_epoch) = parse_x509_serial_and_expiry(cert_der)
            .unwrap_or_else(|| (String::new(), now + 365 * 86_400));
        let cert_pem = der_to_pem("CERTIFICATE", cert_der);

        state.cached_cert_pem = Some(cert_pem.clone());
        state.cached_key_pem = Some(key_pem.clone());
        state.cert_serial = Some(serial.clone());
        state.cert_team_id = Some(team_id.to_string());
        state.cert_expiry_epoch = Some(expiry_epoch);
        save_user_state(self.keychain.as_ref(), &state)?;

        Ok((
            DevelopmentCertificate {
                cert_pem,
                key_pem,
                serial,
                team_id: team_id.to_string(),
                expiry_epoch,
            },
            false,
        ))
    }

    pub async fn download_provisioning_profile(
        &self,
        apple_id: &str,
        team_id: &str,
        app_id_id: &str,
    ) -> Result<Vec<u8>> {
        let mut params = plist::Dictionary::new();
        params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        params.insert("appIdId".into(), plist::Value::String(app_id_id.to_string()));

        let resp = self
            .post_portal(
                apple_id,
                "ios/downloadTeamProvisioningProfile.action",
                params,
            )
            .await?;

        let profile_dict = resp
            .get("provisioningProfile")
            .and_then(|v| v.as_dictionary())
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -5,
                message: "Missing 'provisioningProfile' in portal response".to_string(),
            })?;

        let encoded = profile_dict
            .get("encodedProfile")
            .and_then(|v| v.as_data())
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -6,
                message: "Missing 'encodedProfile' bytes".to_string(),
            })?;

        Ok(encoded.to_vec())
    }

    /// Performs fast 7-day provisioning preparation: reuses cached 365-day cert & private key
    /// and only registers app ID / refreshes `.mobileprovision`.
    pub async fn prepare_signing_bundle(
        &self,
        apple_id: &str,
        team_id: &str,
        udid: &str,
        device_name: &str,
        bundle_id: &str,
        app_name: &str,
    ) -> Result<ProvisioningBundle> {
        self.ensure_device_registered(apple_id, team_id, udid, device_name)
            .await?;
        let app_id = self
            .ensure_app_id(apple_id, team_id, bundle_id, app_name)
            .await?;
        let (cert, reused) = self
            .ensure_development_certificate(apple_id, team_id)
            .await?;
        let profile_data = self
            .download_provisioning_profile(apple_id, team_id, &app_id.app_id_id)
            .await?;

        Ok(ProvisioningBundle {
            team_id: team_id.to_string(),
            bundle_id: bundle_id.to_string(),
            profile_data,
            cert_pem: cert.cert_pem,
            key_pem: cert.key_pem,
            reused_cached_cert: reused,
        })
    }

    async fn post_portal(
        &self,
        apple_id: &str,
        action: &str,
        extra_params: plist::Dictionary,
    ) -> Result<plist::Dictionary> {
        let mut state = load_or_create_user_state(self.keychain.as_ref(), apple_id)?;
        let gs_token = state
            .gs_tokens
            .get(GS_APP_XCODE)
            .cloned()
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -401,
                message: "Missing Xcode GrandSlam token; sign in or repair session first"
                    .to_string(),
            })?;
        let adsid = state.adsid.clone().ok_or_else(|| ZeroStoreError::Portal {
            code: -401,
            message: "Missing ADSID; sign in first".to_string(),
        })?;

        let anisette_data = self.anisette.fetch_anisette_data(&mut state).await?;
        save_user_state(self.keychain.as_ref(), &state)?;

        let cfg = self.anisette.current_config();
        let base_url = cfg
            .endpoints
            .get("developerPortal")
            .map(|e| e.url.trim_end_matches('/').to_string())
            .unwrap_or_else(|| {
                format!("https://developerservices2.apple.com/services/{PROTOCOL_VERSION}")
            });
        let url = format!("{base_url}/{action}?clientId={CLIENT_ID_XCODE}");

        let mut headers_map = self
            .anisette
            .build_headers_for_endpoint("developerPortal", &anisette_data);
        headers_map.insert("X-Apple-GS-Token".to_string(), gs_token);
        headers_map.insert("X-Apple-I-Identity-Id".to_string(), adsid);

        let mut payload = extra_params;
        payload.insert("clientId".into(), plist::Value::String(CLIENT_ID_XCODE.into()));
        payload.insert(
            "protocolVersion".into(),
            plist::Value::String(PROTOCOL_VERSION.into()),
        );
        payload.insert(
            "requestId".into(),
            plist::Value::String(Uuid::new_v4().to_string().to_uppercase()),
        );
        payload.insert("userLocale".into(), plist::Value::Array(vec!["en_US".into()]));

        let mut xml_buf = Vec::new();
        plist::Value::Dictionary(payload).to_writer_xml(&mut xml_buf)?;

        let req_headers = AnisetteClient::to_reqwest_headers(&headers_map)?;
        let resp = self
            .http
            .post(&url)
            .headers(req_headers)
            .body(xml_buf)
            .send()
            .await?;

        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            return Err(ZeroStoreError::HttpStatus {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }

        let dict = plist::Value::from_reader(Cursor::new(&bytes))?
            .into_dictionary()
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -10,
                message: "Portal response is not a plist dictionary".to_string(),
            })?;

        let result_code = dict
            .get("resultCode")
            .and_then(|v| v.as_signed_integer())
            .unwrap_or(0);
        if result_code != 0 {
            let msg = dict
                .get("userString")
                .or_else(|| dict.get("resultString"))
                .and_then(|v| v.as_string())
                .unwrap_or("Developer portal error")
                .to_string();
            return Err(ZeroStoreError::Portal {
                code: result_code,
                message: msg,
            });
        }

        Ok(dict)
    }
}

fn generate_rsa_csr(common_name: &str) -> Result<(String, String)> {
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).map_err(|e| ZeroStoreError::Portal {
        code: -20,
        message: format!("RSA key generation failed: {e}"),
    })?;
    let pkcs8_pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| ZeroStoreError::Portal {
            code: -21,
            message: format!("PKCS#8 encoding failed: {e}"),
        })?
        .to_string();

    let key_pair = KeyPair::from_pem(&pkcs8_pem).map_err(|e| ZeroStoreError::Portal {
        code: -22,
        message: format!("rcgen KeyPair parse failed: {e}"),
    })?;

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| ZeroStoreError::Portal {
            code: -23,
            message: format!("CSR generation failed: {e}"),
        })?;
    let csr_pem = csr.pem().map_err(|e| ZeroStoreError::Portal {
        code: -24,
        message: format!("CSR PEM encoding failed: {e}"),
    })?;

    Ok((pkcs8_pem, csr_pem))
}

fn parse_x509_serial_and_expiry(der: &[u8]) -> Option<(String, i64)> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let serial = cert.raw_serial_as_string();
    let expiry = cert.validity().not_after.timestamp();
    Some((serial, expiry))
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let encoded = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn sanitize_app_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ')
        .collect();
    if cleaned.trim().is_empty() {
        "ZeroStoreApp".to_string()
    } else {
        cleaned.trim().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::keychain::{MemoryKeychainStore, UserAccountState};

    #[test]
    fn rsa_csr_generation_produces_valid_pkcs8_and_csr() {
        let (key_pem, csr_pem) = generate_rsa_csr("ZeroStore").unwrap();
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
    }

    #[tokio::test]
    async fn reuses_cached_365_day_cert_without_hitting_portal() {
        let keychain = Arc::new(MemoryKeychainStore::new());
        let anisette = Arc::new(AnisetteClient::new(keychain.clone(), None).unwrap());
        let portal = DeveloperPortalClient::new(anisette, keychain.clone()).unwrap();

        let mut state = UserAccountState::new_isolated("dev@example.com");
        state.cached_cert_pem = Some("-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n".into());
        state.cached_key_pem = Some("-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n".into());
        state.cert_team_id = Some("TEAM99".into());
        state.cert_serial = Some("SER001".into());
        state.cert_expiry_epoch = Some(Utc::now().timestamp() + 300 * 86_400);
        save_user_state(keychain.as_ref(), &state).unwrap();

        let (cert, reused) = portal
            .ensure_development_certificate("dev@example.com", "TEAM99")
            .await
            .unwrap();
        assert!(reused);
        assert_eq!(cert.serial, "SER001");
    }
}
