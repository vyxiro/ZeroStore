use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use rand::rngs::OsRng;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use x509_parser::prelude::*;

use crate::auth::anisette::{build_apple_http_client, AnisetteClient};
use crate::auth::grandslam::{
    looks_like_html, matched_xcode_version, parse_apple_http_or_plist_error, GrandSlamClient,
    GS_APP_XCODE,
};
use crate::auth::keychain::{load_or_create_user_state, save_user_state, KeychainStore};
use crate::error::{Result, ZeroStoreError};

const PROTOCOL_VERSION: &str = "QH65B2";
const CLIENT_ID_XCODE: &str = "XABBG36SBA";

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct DeveloperTeam {
    pub team_id: String,
    pub name: String,
    pub team_type: String,
    pub status: String,
    pub is_free_personal: bool,
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct DevelopmentCertificateInfo {
    pub serial_number: String,
    pub name: String,
    pub machine_name: String,
    pub expiration_date: String,
    pub status_code: i64,
    pub is_zerostore: bool,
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
pub struct ExtensionTarget {
    pub bundle_id: String,
    pub app_name: String,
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
    grandslam: Option<Arc<GrandSlamClient>>,
    /// In-memory cache of confirmed registered devices (`apple_id|team_id|udid`) so batch
    /// refreshes don't repeat `listDevices.action` + Anisette for every app and extension.
    verified_devices: RwLock<BTreeSet<String>>,
    /// Short-lived (60s) in-memory cache of `listAppIds.action` per `apple_id|team_id` so
    /// batch refreshes reuse one portal lookup across all apps and nested extensions.
    cached_app_ids: RwLock<BTreeMap<String, (Instant, Vec<AppIdRecord>)>>,
}

impl DeveloperPortalClient {
    pub fn new(anisette: Arc<AnisetteClient>, keychain: Arc<dyn KeychainStore>) -> Result<Self> {
        let http = build_apple_http_client(25)?;
        Ok(Self {
            http,
            anisette,
            keychain,
            grandslam: None,
            verified_devices: RwLock::new(BTreeSet::new()),
            cached_app_ids: RwLock::new(BTreeMap::new()),
        })
    }

    /// Attaches a `GrandSlamClient` so Portal `1100` (expired GS token) can silently renew
    /// `com.apple.gs.xcode.auth` via passwordless `o="apptokens"` before requiring re-login.
    pub fn with_grandslam(mut self, grandslam: Arc<GrandSlamClient>) -> Self {
        self.grandslam = Some(grandslam);
        self
    }

    pub async fn list_teams(&self, apple_id: &str) -> Result<Vec<DeveloperTeam>> {
        let state = load_or_create_user_state(self.keychain.as_ref(), apple_id)?;
        let selected_id = state.selected_team_id.clone();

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

        let mut all_teams = Vec::new();
        for item in teams_arr {
            if let Some(d) = item.as_dictionary() {
                let team_id = d
                    .get("teamId")
                    .and_then(|v| v.as_string())
                    .unwrap_or_default()
                    .to_string();
                if team_id.is_empty() {
                    continue;
                }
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
                let status = d
                    .get("status")
                    .and_then(|v| v.as_string())
                    .unwrap_or("active")
                    .to_string();
                let has_pending_pla = d
                    .get("currentTeamMember")
                    .and_then(|v| v.as_dictionary())
                    .and_then(|m| m.get("needsLicenseAgreement"))
                    .and_then(|v| v.as_boolean())
                    .unwrap_or(false);

                let is_free_personal = team_type.eq_ignore_ascii_case("Individual")
                    || name.to_ascii_lowercase().contains("personal team")
                    || d.get("freeProvisioning")
                        .and_then(|v| v.as_boolean())
                        .unwrap_or(false);
                let normalized_status = if has_pending_pla {
                    "pla_pending".to_string()
                } else {
                    status
                };
                let selected = selected_id.as_deref() == Some(team_id.as_str());

                all_teams.push(DeveloperTeam {
                    team_id,
                    name,
                    team_type,
                    status: normalized_status,
                    is_free_personal,
                    selected,
                });
            }
        }

        // Filter out expired/inactive/PLA-blocked external teams when active usable teams exist
        let active_teams: Vec<DeveloperTeam> = all_teams
            .iter()
            .filter(|t| is_team_usable(t))
            .cloned()
            .collect();
        let mut teams = if active_teams.is_empty() {
            all_teams
        } else {
            active_teams
        };

        // Prioritize explicitly selected team, then active Personal/Individual Free Team
        teams.sort_by(|a, b| {
            b.selected
                .cmp(&a.selected)
                .then_with(|| is_team_usable(b).cmp(&is_team_usable(a)))
                .then_with(|| b.is_free_personal.cmp(&a.is_free_personal))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        Ok(teams)
    }

    /// Whether `team_id` is in this account's live team list. Never trusts a
    /// caller-supplied team ID blindly: presenting another account's team
    /// (e.g. your own `M867DGWAJ8` while signed in as a friend) makes Apple
    /// return `3170 Unable to find a team… to which you belong`.
    pub async fn team_belongs_to_account(&self, apple_id: &str, team_id: &str) -> bool {
        let t = team_id.trim();
        if t.is_empty() {
            return false;
        }
        match self.list_teams(apple_id).await {
            Ok(teams) => teams.iter().any(|x| x.team_id == t),
            Err(_) => false,
        }
    }

    pub fn select_team(&self, apple_id: &str, team_id: &str) -> Result<()> {
        let mut state = load_or_create_user_state(self.keychain.as_ref(), apple_id)?;
        state.selected_team_id = if team_id.trim().is_empty() {
            None
        } else {
            Some(team_id.trim().to_string())
        };
        save_user_state(self.keychain.as_ref(), &state)
    }

    pub async fn list_development_certificates(
        &self,
        apple_id: &str,
        team_id: &str,
    ) -> Result<Vec<DevelopmentCertificateInfo>> {
        let mut params = plist::Dictionary::new();
        params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        let resp = self
            .post_portal(apple_id, "ios/listAllDevelopmentCerts.action", params)
            .await?;
        let mut out = Vec::new();
        if let Some(certs) = resp.get("certificates").and_then(|v| v.as_array()) {
            for cert in certs {
                let Some(d) = cert.as_dictionary() else {
                    continue;
                };
                let serial_number = d
                    .get("serialNumber")
                    .and_then(|v| v.as_string())
                    .unwrap_or_default()
                    .to_string();
                if serial_number.is_empty() {
                    continue;
                }
                let name = d
                    .get("name")
                    .and_then(|v| v.as_string())
                    .unwrap_or("Apple Development")
                    .to_string();
                let machine_name = d
                    .get("machineName")
                    .and_then(|v| v.as_string())
                    .unwrap_or_default()
                    .to_string();
                let expiration_date = d
                    .get("expirationDate")
                    .and_then(|v| v.as_string())
                    .unwrap_or_default()
                    .to_string();
                let status_code = d
                    .get("statusCode")
                    .and_then(|v| v.as_signed_integer())
                    .unwrap_or(0);
                out.push(DevelopmentCertificateInfo {
                    serial_number,
                    name,
                    is_zerostore: machine_name == "ZeroStore" || machine_name == "ZeroLoader",
                    machine_name,
                    expiration_date,
                    status_code,
                });
            }
        }
        Ok(out)
    }

    pub async fn revoke_development_certificate(
        &self,
        apple_id: &str,
        team_id: &str,
        serial_number: &str,
    ) -> Result<()> {
        let mut params = plist::Dictionary::new();
        params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        params.insert(
            "serialNumber".into(),
            plist::Value::String(serial_number.to_string()),
        );
        let _ = self
            .post_portal(apple_id, "ios/revokeDevelopmentCert.action", params)
            .await?;

        let mut state = load_or_create_user_state(self.keychain.as_ref(), apple_id)?;
        if state
            .cert_serial
            .as_deref()
            .map(|s| normalize_serial(s) == normalize_serial(serial_number))
            .unwrap_or(false)
        {
            clear_cached_cert(&mut state);
            save_user_state(self.keychain.as_ref(), &state)?;
        }
        Ok(())
    }

    pub async fn list_app_ids(&self, apple_id: &str, team_id: &str) -> Result<Vec<AppIdRecord>> {
        let mut params = plist::Dictionary::new();
        params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        let resp = self
            .post_portal(apple_id, "ios/listAppIds.action", params)
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = resp.get("appIds").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(d) = item.as_dictionary() {
                    let identifier = d
                        .get("identifier")
                        .and_then(|v| v.as_string())
                        .unwrap_or_default()
                        .to_string();
                    let app_id_id = d
                        .get("appIdId")
                        .and_then(|v| v.as_string())
                        .unwrap_or_default()
                        .to_string();
                    let name = d
                        .get("name")
                        .and_then(|v| v.as_string())
                        .unwrap_or(&identifier)
                        .to_string();
                    if !app_id_id.is_empty() {
                        out.push(AppIdRecord {
                            app_id_id,
                            identifier,
                            name,
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    pub async fn delete_app_id(
        &self,
        apple_id: &str,
        team_id: &str,
        app_id_id: &str,
    ) -> Result<()> {
        let mut params = plist::Dictionary::new();
        params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        params.insert("appIdId".into(), plist::Value::String(app_id_id.to_string()));
        let _ = self
            .post_portal(apple_id, "ios/deleteAppId.action", params)
            .await?;
        let cache_key = format!("{}|{}", apple_id.to_ascii_lowercase(), team_id);
        if let Ok(mut guard) = self.cached_app_ids.write() {
            guard.remove(&cache_key);
        }
        Ok(())
    }

    pub async fn ensure_device_registered(
        &self,
        apple_id: &str,
        team_id: &str,
        udid: &str,
        device_name: &str,
    ) -> Result<()> {
        let cache_key = format!("{}|{}|{}", apple_id.to_ascii_lowercase(), team_id, udid);
        if self
            .verified_devices
            .read()
            .ok()
            .map(|g| g.contains(&cache_key))
            .unwrap_or(false)
        {
            return Ok(());
        }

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
            if let Ok(mut guard) = self.verified_devices.write() {
                guard.insert(cache_key);
            }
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
        if let Ok(mut guard) = self.verified_devices.write() {
            guard.insert(cache_key);
        }
        Ok(())
    }

    pub async fn ensure_app_id(
        &self,
        apple_id: &str,
        team_id: &str,
        bundle_id: &str,
        app_name: &str,
    ) -> Result<AppIdRecord> {
        let cache_key = format!("{}|{}", apple_id.to_ascii_lowercase(), team_id);
        let ttl = Duration::from_secs(60);
        if let Some(hit) = self.cached_app_ids.read().ok().and_then(|g| {
            let (ts, list) = g.get(&cache_key)?;
            if ts.elapsed() < ttl {
                list.iter().find(|rec| rec.identifier == bundle_id).cloned()
            } else {
                None
            }
        }) {
            return Ok(hit);
        }

        let mut list_params = plist::Dictionary::new();
        list_params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        let list_resp = self
            .post_portal(apple_id, "ios/listAppIds.action", list_params)
            .await?;

        let mut fetched_records = Vec::new();
        let mut matched: Option<AppIdRecord> = None;
        if let Some(arr) = list_resp.get("appIds").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(d) = item.as_dictionary() {
                    let ident = d
                        .get("identifier")
                        .and_then(|v| v.as_string())
                        .unwrap_or_default()
                        .to_string();
                    if ident.is_empty() {
                        continue;
                    }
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
                    let rec = AppIdRecord {
                        app_id_id,
                        identifier: ident,
                        name,
                    };
                    if rec.identifier == bundle_id {
                        matched = Some(rec.clone());
                    }
                    fetched_records.push(rec);
                }
            }
        }
        if let Ok(mut guard) = self.cached_app_ids.write() {
            guard.insert(cache_key.clone(), (Instant::now(), fetched_records));
        }
        if let Some(found) = matched {
            return Ok(found);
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

        let created = AppIdRecord {
            app_id_id: app_id_dict
                .get("appIdId")
                .and_then(|v| v.as_string())
                .unwrap_or_default()
                .to_string(),
            identifier: bundle_id.to_string(),
            name: app_name.to_string(),
        };
        if let Ok(mut guard) = self.cached_app_ids.write() {
            if let Some((ts, list)) = guard.get_mut(&cache_key) {
                *ts = Instant::now();
                list.push(created.clone());
            }
        }
        Ok(created)
    }

    /// Returns a valid cached 365-day certificate after reconciling its serial against Apple's live
    /// certificate list (fixing Developer error 7252 on stale/revoked local serials), or requests a
    /// new RSA-2048 certificate via `submitDevelopmentCSR.action` and caches it for 365 days.
    pub async fn ensure_development_certificate(
        &self,
        apple_id: &str,
        team_id: &str,
    ) -> Result<(DevelopmentCertificate, bool)> {
        let now = Utc::now().timestamp();
        let mut state = load_or_create_user_state(self.keychain.as_ref(), apple_id)?;
        let has_live_session = state.gs_tokens.contains_key(GS_APP_XCODE) && state.adsid.is_some();

        let live_certs = if has_live_session {
            self.list_development_certificates(apple_id, team_id)
                .await
                .ok()
        } else {
            None
        };

        if state.has_valid_cached_cert(team_id, now) {
            let cached_serial = state.cert_serial.clone().unwrap_or_default();
            let confirmed_live = match &live_certs {
                Some(certs) if !cached_serial.is_empty() => certs.iter().any(|c| {
                    normalize_serial(&c.serial_number) == normalize_serial(&cached_serial)
                        && c.status_code == 0
                }),
                // Offline/unauthenticated test fallback: keep local cache when portal isn't queried
                None => true,
                Some(_) => false,
            };

            if confirmed_live {
                return Ok((
                    DevelopmentCertificate {
                        cert_pem: state.cached_cert_pem.clone().unwrap(),
                        key_pem: state.cached_key_pem.clone().unwrap(),
                        serial: cached_serial,
                        team_id: team_id.to_string(),
                        expiry_epoch: state.cert_expiry_epoch.unwrap_or(now + 365 * 86_400),
                    },
                    true,
                ));
            }

            // Stale local cert no longer exists on Apple's servers (fixes Error 7252):
            // purge local cache cleanly instead of blindly calling revokeDevelopmentCert.
            tracing::warn!(
                "Cached certificate serial '{cached_serial}' missing on Apple servers; purging stale cache"
            );
            clear_cached_cert(&mut state);
            save_user_state(self.keychain.as_ref(), &state)?;
        }

        // Generate 2048-bit RSA keypair & CSR
        let (key_pem, csr_pem) = generate_rsa_csr("ZeroStore")?;

        // Reconcile against live server certs; revoke only confirmed live ZeroStore-owned certs
        // if needed so free accounts stay within active certificate limits without triggering 7252.
        let certs_to_check = match live_certs {
            Some(c) => c,
            None => self
                .list_development_certificates(apple_id, team_id)
                .await
                .unwrap_or_default(),
        };

        // Cert lock (default on): never silently revoke a certificate owned by
        // another sideloading tool (SideStore/Sideloadly/AltStore/…), nor mint a
        // replacement while one is active. Free Apple IDs get a single
        // development-cert slot, so issuing our cert would force-revoke theirs.
        // Refuse with a one-line receipt instead of burning their certificate.
        if !state.allow_cert_rotation {
            if let Some(foreign) = certs_to_check
                .iter()
                .find(|c| !c.is_zerostore && c.status_code == 0 && !c.serial_number.is_empty())
            {
                let protected = state
                    .cert_serial
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("none");
                let node = state
                    .adi_pb_node_id
                    .as_deref()
                    .filter(|n| !n.is_empty())
                    .unwrap_or("unknown");
                return Err(ZeroStoreError::Portal {
                    code: 7460,
                    message: format!(
                        "[ensure_certificate] apple=7460 node={node} cert={protected} CertOwnedElsewhere(serial={foreign_serial}) blocked: another sideloading tool owns this Apple ID — active development cert serial {foreign_serial} (machine \"{foreign_machine}\"). Cert rotation is LOCKED; ZeroStore will not revoke it. Unlock cert rotation to replace it, or free the slot in the other tool first.",
                        foreign_serial = foreign.serial_number,
                        foreign_machine = foreign.machine_name
                    ),
                });
            }
        }

        for cert in certs_to_check {
            if cert.is_zerostore && !cert.serial_number.is_empty() && cert.status_code == 0 {
                let _ = self
                    .revoke_development_certificate(apple_id, team_id, &cert.serial_number)
                    .await;
            }
        }

        let submit_resp = match self
            .submit_development_csr_raw(apple_id, team_id, &state.device_id, &csr_pem)
            .await
        {
            Ok(resp) => resp,
            Err(ZeroStoreError::Portal {
                code: 7460 | -7460,
                ..
            }) => {
                // Apple reports an existing iOS Development certificate or pending CSR (Error 7460).
                // List all live certificates on this team, revoke them, and retry CSR submission.
                let live_on_7460 = self
                    .list_development_certificates(apple_id, team_id)
                    .await?;
                for cert in live_on_7460 {
                    // While the cert lock is engaged only ZeroStore-owned certs
                    // may be auto-revoked here; a foreign certificate is never
                    // burned silently (the guard above already errored out).
                    if !cert.serial_number.is_empty()
                        && (state.allow_cert_rotation || cert.is_zerostore)
                    {
                        let _ = self
                            .revoke_development_certificate(apple_id, team_id, &cert.serial_number)
                            .await;
                    }
                }
                self.submit_development_csr_raw(apple_id, team_id, &state.device_id, &csr_pem)
                    .await?
            }
            Err(err) => return Err(err),
        };

        let cert_dict = submit_resp
            .get("certRequest")
            .and_then(|v| v.as_dictionary())
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -3,
                message: "Missing 'certRequest' in submitDevelopmentCSR response".to_string(),
            })?;

        let cert_der = match cert_dict.get("certContent").and_then(|v| v.as_data()) {
            Some(bytes) => bytes.to_vec(),
            None => {
                let req_id = cert_dict
                    .get("certRequestId")
                    .and_then(|v| v.as_string())
                    .map(str::to_string);
                self.fetch_issued_cert_der_from_portal(apple_id, team_id, req_id.as_deref())
                    .await?
            }
        };

        let (serial, expiry_epoch) = parse_x509_serial_and_expiry(&cert_der)
            .unwrap_or_else(|| (String::new(), now + 365 * 86_400));
        let cert_pem = der_to_pem("CERTIFICATE", &cert_der);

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

    async fn submit_development_csr_raw(
        &self,
        apple_id: &str,
        team_id: &str,
        machine_id: &str,
        csr_pem: &str,
    ) -> Result<plist::Dictionary> {
        let mut csr_params = plist::Dictionary::new();
        csr_params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        csr_params.insert("csrContent".into(), plist::Value::String(csr_pem.to_string()));
        csr_params.insert(
            "machineId".into(),
            plist::Value::String(machine_id.to_string()),
        );
        csr_params.insert(
            "machineName".into(),
            plist::Value::String("ZeroStore".to_string()),
        );
        self.post_portal(apple_id, "ios/submitDevelopmentCSR.action", csr_params)
            .await
    }

    async fn fetch_issued_cert_der_from_portal(
        &self,
        apple_id: &str,
        team_id: &str,
        cert_request_id: Option<&str>,
    ) -> Result<Vec<u8>> {
        let mut params = plist::Dictionary::new();
        params.insert("teamId".into(), plist::Value::String(team_id.to_string()));
        let resp = self
            .post_portal(apple_id, "ios/listAllDevelopmentCerts.action", params)
            .await?;
        let certs = resp
            .get("certificates")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ZeroStoreError::Portal {
                code: -4,
                message: "Missing 'certContent' DER bytes from Apple".to_string(),
            })?;

        // Prefer certificate matching certRequestId or ZeroStore machineName, else first with certContent
        for pass in 0..2 {
            for item in certs {
                let Some(d) = item.as_dictionary() else {
                    continue;
                };
                let Some(bytes) = d.get("certContent").and_then(|v| v.as_data()) else {
                    continue;
                };
                if pass == 0 {
                    let id_match = cert_request_id
                        .map(|id| {
                            d.get("certificateId")
                                .and_then(|v| v.as_string())
                                .map(|s| s == id)
                                .unwrap_or(false)
                        })
                        .unwrap_or(false);
                    let name_match = matches!(
                        d.get("machineName").and_then(|v| v.as_string()),
                        Some("ZeroStore" | "ZeroLoader")
                    );
                    if id_match || name_match {
                        return Ok(bytes.to_vec());
                    }
                } else {
                    return Ok(bytes.to_vec());
                }
            }
        }

        Err(ZeroStoreError::Portal {
            code: -4,
            message: "Missing 'certContent' DER bytes from Apple".to_string(),
        })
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

    pub async fn prepare_extension_profiles(
        &self,
        apple_id: &str,
        team_id: &str,
        udid: &str,
        device_name: &str,
        extensions: &[ExtensionTarget],
    ) -> Result<BTreeMap<String, Vec<u8>>> {
        if extensions.is_empty() {
            return Ok(BTreeMap::new());
        }
        self.ensure_device_registered(apple_id, team_id, udid, device_name)
            .await?;
        let mut profiles = BTreeMap::new();
        for ext in extensions {
            let app_id = self
                .ensure_app_id(apple_id, team_id, &ext.bundle_id, &ext.app_name)
                .await?;
            let profile_data = self
                .download_provisioning_profile(apple_id, team_id, &app_id.app_id_id)
                .await?;
            profiles.insert(ext.bundle_id.clone(), profile_data);
        }
        Ok(profiles)
    }

    async fn post_portal(
        &self,
        apple_id: &str,
        action: &str,
        extra_params: plist::Dictionary,
    ) -> Result<plist::Dictionary> {
        match self
            .post_portal_once(apple_id, action, extra_params.clone())
            .await
        {
            Err(ZeroStoreError::Portal {
                code: 1100 | -1100, ..
            }) => {
                // Attempt silent, passwordless GS app-token renewal via `o="apptokens"` before
                // giving up and clearing the cached session.
                if let Some(gs) = &self.grandslam {
                    let can_renew = load_or_create_user_state(self.keychain.as_ref(), apple_id)
                        .map(|s| {
                            s.adsid.is_some()
                                && s.idms_token.is_some()
                                && s.session_key.is_some()
                                && s.gs_cookie.is_some()
                        })
                        .unwrap_or(false);
                    if can_renew && gs.refresh_app_token(apple_id, GS_APP_XCODE).await.is_ok() {
                        if let Ok(resp) = self.post_portal_once(apple_id, action, extra_params).await
                        {
                            return Ok(resp);
                        }
                    }
                }

                // Root session truly expired: clear stale GS tokens while keeping adi.pb &
                // cached 365-day cert intact so the UI cleanly transitions to sign-in.
                if let Ok(mut state) = load_or_create_user_state(self.keychain.as_ref(), apple_id) {
                    state.clear_stale_tokens_preserving_adi_and_cert();
                    let _ = save_user_state(self.keychain.as_ref(), &state);
                }
                Err(ZeroStoreError::Portal {
                    code: 1100,
                    message: "Your Apple session has expired. Please sign in again or import a fresh .zsbundle from ZeroLoader."
                        .to_string(),
                })
            }
            other => other,
        }
    }

    async fn post_portal_once(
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
        // Ensure developerPortal matches the Anisette minting node if an older cached
        // client-config.json still contains the legacy static `Xcode`/`<PC>`/`16.2` override.
        if !self.anisette.has_user_header("X-Mme-Client-Info") {
            if let Some(ci) = &anisette_data.client_info {
                let current_ci = headers_map
                    .get("X-Mme-Client-Info")
                    .map(String::as_str)
                    .unwrap_or("");
                if !ci.trim().is_empty()
                    && (current_ci.is_empty()
                        || current_ci == crate::auth::anisette::DEFAULT_WINDOWS_CLIENT_INFO)
                {
                    headers_map.insert("X-Mme-Client-Info".to_string(), ci.clone());
                }
            }
        }
        if !self.anisette.has_user_header("User-Agent") {
            if let Some(ua) = &anisette_data.user_agent {
                let current_ua = headers_map.get("User-Agent").map(String::as_str).unwrap_or("");
                if !ua.trim().is_empty() && (current_ua.is_empty() || current_ua == "Xcode") {
                    headers_map.insert("User-Agent".to_string(), ua.clone());
                }
            }
        }
        let matched_xcode = matched_xcode_version(
            headers_map
                .get("X-Mme-Client-Info")
                .map(String::as_str)
                .unwrap_or(""),
        );
        if !self.anisette.has_user_header("X-Xcode-Version")
            && headers_map.get("X-Xcode-Version").map(String::as_str) == Some("16.2 (16C5032a)")
        {
            headers_map.insert("X-Xcode-Version".to_string(), matched_xcode.to_string());
        }
        headers_map
            .entry("X-Apple-App-Info".to_string())
            .or_insert_with(|| GS_APP_XCODE.to_string());
        headers_map
            .entry("X-Xcode-Version".to_string())
            .or_insert_with(|| matched_xcode.to_string());
        headers_map
            .entry("X-Apple-I-TimeZone".to_string())
            .or_insert_with(|| "UTC".to_string());
        headers_map
            .entry("X-Apple-Locale".to_string())
            .or_insert_with(|| "en_US".to_string());
        headers_map
            .entry("Connection".to_string())
            .or_insert_with(|| "close".to_string());
        headers_map.insert("X-Apple-GS-Token".to_string(), gs_token);
        headers_map.insert("X-Apple-I-Identity-Id".to_string(), adsid);

        if std::env::var_os("ZEROSTORE_DEBUG").is_some() {
            let mut safe_hdrs = headers_map.clone();
            if safe_hdrs.contains_key("X-Apple-GS-Token") {
                safe_hdrs.insert("X-Apple-GS-Token".to_string(), "<redacted>".to_string());
            }
            eprintln!("[portal-debug] url={url} headers={safe_hdrs:?}");
        }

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
        if !status.is_success() || looks_like_html(&bytes) {
            return Err(parse_apple_http_or_plist_error(status.as_u16(), &bytes));
        }

        let dict = plist::Value::from_reader(Cursor::new(&bytes))
            .map_err(|_| parse_apple_http_or_plist_error(status.as_u16(), &bytes))?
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
            if result_code == 1100 || result_code == -1100 {
                // Signal `post_portal` to attempt silent `apptokens` renewal before clearing state.
                return Err(ZeroStoreError::Portal {
                    code: 1100,
                    message: "Your Apple session has expired. Please sign in again or import a fresh .zsbundle from ZeroLoader."
                        .to_string(),
                });
            }
            if result_code == 4550 || result_code == -4550 {
                return Err(ZeroStoreError::Portal {
                    code: 4550,
                    message: "Apple Developer Program License Agreement (PLA) acceptance required (Error 4550). Sign in at developer.apple.com/account to accept, or select your Personal Free Team.".to_string(),
                });
            }
            if result_code == 7252 || result_code == -7252 {
                let mut state = load_or_create_user_state(self.keychain.as_ref(), apple_id)?;
                clear_cached_cert(&mut state);
                let _ = save_user_state(self.keychain.as_ref(), &state);
                return Err(ZeroStoreError::Portal {
                    code: 7252,
                    message: "Apple rejected certificate operation because the cached serial no longer exists (Error 7252). Stale local certificate cache has been cleared; please retry.".to_string(),
                });
            }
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

pub(crate) fn parse_x509_serial_and_expiry(der: &[u8]) -> Option<(String, i64)> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let serial = cert.raw_serial_as_string();
    let expiry = cert.validity().not_after.timestamp();
    Some((serial, expiry))
}

pub(crate) fn der_to_pem(label: &str, der: &[u8]) -> String {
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

fn is_team_usable(team: &DeveloperTeam) -> bool {
    let st = team.status.to_ascii_lowercase();
    st != "expired" && st != "inactive" && st != "revoked" && st != "pla_pending"
}

pub(crate) fn normalize_serial(serial: &str) -> String {
    let stripped: String = serial
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    let trimmed = stripped.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

fn clear_cached_cert(state: &mut crate::auth::keychain::UserAccountState) {
    state.cached_cert_pem = None;
    state.cached_key_pem = None;
    state.cert_serial = None;
    state.cert_team_id = None;
    state.cert_expiry_epoch = None;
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

    #[tokio::test]
    async fn reconciles_stale_cached_cert_and_prevents_7252() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};
        use crate::auth::anisette::{AnisetteNodeConfig, ClientConfig, EMBEDDED_CLIENT_CONFIG_JSON};
        use crate::auth::keychain::CLIENT_CONFIG_CACHE_KEY;

        let portal_server = MockServer::start().await;
        let anisette_server = MockServer::start().await;
        let revoked_stale_called = Arc::new(AtomicBool::new(false));
        let revoked_flag = revoked_stale_called.clone();

        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "X-Apple-I-MD": "OTP",
                "X-Apple-I-MD-M": "MID"
            })))
            .mount(&anisette_server)
            .await;

        // Live server says NO certificates exist -> cached STALE999 is gone!
        Mock::given(method("POST"))
            .and(path_regex(".*listAllDevelopmentCerts\\.action"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes({
                let mut d = plist::Dictionary::new();
                d.insert("resultCode".into(), plist::Value::Integer(0.into()));
                d.insert("certificates".into(), plist::Value::Array(vec![]));
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                buf
            }))
            .mount(&portal_server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(".*revokeDevelopmentCert\\.action"))
            .respond_with(move |_req: &Request| {
                revoked_flag.store(true, Ordering::SeqCst);
                ResponseTemplate::new(500)
            })
            .mount(&portal_server)
            .await;

        // Fresh cert DER from rcgen
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert_der = rcgen::CertificateParams::new(vec!["zerostore".into()])
            .unwrap()
            .self_signed(&kp)
            .unwrap()
            .der()
            .to_vec();

        Mock::given(method("POST"))
            .and(path_regex(".*submitDevelopmentCSR\\.action"))
            .respond_with(move |_req: &Request| {
                let mut cert_req = plist::Dictionary::new();
                cert_req.insert("certContent".into(), plist::Value::Data(cert_der.clone()));
                let mut d = plist::Dictionary::new();
                d.insert("resultCode".into(), plist::Value::Integer(0.into()));
                d.insert("certRequest".into(), plist::Value::Dictionary(cert_req));
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                ResponseTemplate::new(200).set_body_bytes(buf)
            })
            .mount(&portal_server)
            .await;

        let mut cfg: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).unwrap();
        cfg.endpoints.get_mut("developerPortal").unwrap().url =
            format!("{}/services/QH65B2", portal_server.uri());
        cfg.anisette_nodes = vec![AnisetteNodeConfig {
            id: "mock".into(),
            name: "Mock".into(),
            url: anisette_server.uri(),
            platform: "windows".into(),
            protocol: "v1".into(),
            priority: 1,
            health_path: "/".into(),
            timeout_ms: 2000,
            enabled: true,
        }];

        let keychain = Arc::new(MemoryKeychainStore::new());
        keychain
            .set_bytes(CLIENT_CONFIG_CACHE_KEY.to_string(), serde_json::to_vec(&cfg).unwrap())
            .unwrap();
        let anisette = Arc::new(AnisetteClient::new(keychain.clone(), None).unwrap());
        let portal = DeveloperPortalClient::new(anisette, keychain.clone()).unwrap();

        let mut state = UserAccountState::new_isolated("dev@example.com");
        state.adsid = Some("adsid".into());
        state.gs_tokens.insert(GS_APP_XCODE.into(), "tok".into());
        state.cached_cert_pem = Some("STALE".into());
        state.cached_key_pem = Some("STALEKEY".into());
        state.cert_team_id = Some("TEAM99".into());
        state.cert_serial = Some("STALE999".into());
        state.cert_expiry_epoch = Some(Utc::now().timestamp() + 300 * 86_400);
        save_user_state(keychain.as_ref(), &state).unwrap();

        let (cert, reused) = portal
            .ensure_development_certificate("dev@example.com", "TEAM99")
            .await
            .unwrap();
        assert!(!reused);
        assert!(!revoked_stale_called.load(Ordering::SeqCst));
        assert!(cert.cert_pem.contains("BEGIN CERTIFICATE"));
    }

    /// Builds a portal/anisette mock environment whose `listAllDevelopmentCerts`
    /// returns one FOREIGN active certificate owned by another tool, and a client
    /// whose cached cert is stale (so a new cert would need to be minted).
    /// `revoked_called`/`csr_called` tripwires record any revocation or CSR.
    struct ForeignCertEnv {
        portal: DeveloperPortalClient,
        keychain: Arc<MemoryKeychainStore>,
        revoked_called: Arc<std::sync::atomic::AtomicBool>,
        csr_called: Arc<std::sync::atomic::AtomicBool>,
        // Held so the mock servers stay alive for the duration of the test.
        _portal_server: wiremock::MockServer,
        _anisette_server: wiremock::MockServer,
    }

    async fn foreign_cert_env() -> ForeignCertEnv {
        use std::sync::atomic::{AtomicBool, Ordering};
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};
        use crate::auth::anisette::{
            AnisetteNodeConfig, ClientConfig, EMBEDDED_CLIENT_CONFIG_JSON,
        };
        use crate::auth::keychain::CLIENT_CONFIG_CACHE_KEY;

        let portal_server = MockServer::start().await;
        let anisette_server = MockServer::start().await;
        let revoked_called = Arc::new(AtomicBool::new(false));
        let csr_called = Arc::new(AtomicBool::new(false));

        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "X-Apple-I-MD": "OTP",
                "X-Apple-I-MD-M": "MID"
            })))
            .mount(&anisette_server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(".*listAllDevelopmentCerts\\.action"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes({
                let mut foreign = plist::Dictionary::new();
                foreign.insert("serialNumber".into(), plist::Value::String("FOREIGN1".into()));
                foreign.insert("name".into(), plist::Value::String("Apple Development".into()));
                foreign.insert("machineName".into(), plist::Value::String("SideStore".into()));
                foreign.insert("statusCode".into(), plist::Value::Integer(0.into()));
                let mut d = plist::Dictionary::new();
                d.insert("resultCode".into(), plist::Value::Integer(0.into()));
                d.insert(
                    "certificates".into(),
                    plist::Value::Array(vec![plist::Value::Dictionary(foreign)]),
                );
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                buf
            }))
            .mount(&portal_server)
            .await;

        let revoked_flag = revoked_called.clone();
        Mock::given(method("POST"))
            .and(path_regex(".*revokeDevelopmentCert\\.action"))
            .respond_with(move |_req: &Request| {
                revoked_flag.store(true, Ordering::SeqCst);
                ResponseTemplate::new(200)
            })
            .mount(&portal_server)
            .await;

        let csr_flag = csr_called.clone();
        Mock::given(method("POST"))
            .and(path_regex(".*submitDevelopmentCSR\\.action"))
            .respond_with(move |_req: &Request| {
                csr_flag.store(true, Ordering::SeqCst);
                let kp = rcgen::KeyPair::generate().unwrap();
                let cert_der = rcgen::CertificateParams::new(vec!["zerostore".into()])
                    .unwrap()
                    .self_signed(&kp)
                    .unwrap()
                    .der()
                    .to_vec();
                let mut cert_req = plist::Dictionary::new();
                cert_req.insert("certContent".into(), plist::Value::Data(cert_der));
                let mut d = plist::Dictionary::new();
                d.insert("resultCode".into(), plist::Value::Integer(0.into()));
                d.insert("certRequest".into(), plist::Value::Dictionary(cert_req));
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                ResponseTemplate::new(200).set_body_bytes(buf)
            })
            .mount(&portal_server)
            .await;

        let mut cfg: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).unwrap();
        cfg.endpoints.get_mut("developerPortal").unwrap().url =
            format!("{}/services/QH65B2", portal_server.uri());
        cfg.anisette_nodes = vec![AnisetteNodeConfig {
            id: "mock".into(),
            name: "Mock".into(),
            url: anisette_server.uri(),
            platform: "windows".into(),
            protocol: "v1".into(),
            priority: 1,
            health_path: "/".into(),
            timeout_ms: 2000,
            enabled: true,
        }];

        let keychain = Arc::new(MemoryKeychainStore::new());
        keychain
            .set_bytes(
                CLIENT_CONFIG_CACHE_KEY.to_string(),
                serde_json::to_vec(&cfg).unwrap(),
            )
            .unwrap();
        let anisette = Arc::new(AnisetteClient::new(keychain.clone(), None).unwrap());
        let portal = DeveloperPortalClient::new(anisette, keychain.clone()).unwrap();

        ForeignCertEnv {
            portal,
            keychain,
            revoked_called,
            csr_called,
            _portal_server: portal_server,
            _anisette_server: anisette_server,
        }
    }

    fn seed_stale_cached_cert(keychain: &MemoryKeychainStore, allow_rotation: bool) {
        let mut state = UserAccountState::new_isolated("dev@example.com");
        state.adsid = Some("adsid".into());
        state.gs_tokens.insert(GS_APP_XCODE.into(), "tok".into());
        state.cached_cert_pem = Some("STALE".into());
        state.cached_key_pem = Some("STALEKEY".into());
        state.cert_team_id = Some("TEAM99".into());
        state.cert_serial = Some("STALE999".into());
        state.cert_expiry_epoch = Some(Utc::now().timestamp() + 300 * 86_400);
        state.allow_cert_rotation = allow_rotation;
        save_user_state(keychain, &state).unwrap();
    }

    #[tokio::test]
    async fn cert_lock_refuses_to_revoke_foreign_certificate() {
        use std::sync::atomic::Ordering;
        let env = foreign_cert_env().await;
        seed_stale_cached_cert(env.keychain.as_ref(), false);

        let err = env
            .portal
            .ensure_development_certificate("dev@example.com", "TEAM99")
            .await
            .expect_err("locked rotation over a foreign cert must fail");
        let msg = format!("{err}");
        assert!(msg.contains("Cert rotation is LOCKED"), "unexpected: {msg}");
        assert!(
            msg.contains("FOREIGN1"),
            "receipt should name the foreign serial: {msg}"
        );
        assert!(
            !env.revoked_called.load(Ordering::SeqCst),
            "must not revoke any cert while locked"
        );
        assert!(
            !env.csr_called.load(Ordering::SeqCst),
            "must not submit a CSR while locked"
        );
    }

    #[tokio::test]
    async fn cert_unlock_permits_rotation_past_foreign_certificate() {
        use std::sync::atomic::Ordering;
        let env = foreign_cert_env().await;
        seed_stale_cached_cert(env.keychain.as_ref(), true);

        let (cert, reused) = env
            .portal
            .ensure_development_certificate("dev@example.com", "TEAM99")
            .await
            .expect("unlocked rotation should mint a fresh cert");
        assert!(!reused);
        assert!(cert.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(
            env.csr_called.load(Ordering::SeqCst),
            "unlocking should allow the CSR through"
        );
    }

    #[tokio::test]
    async fn prioritizes_personal_free_team_and_maps_4550_pla_error() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        use crate::auth::anisette::{AnisetteNodeConfig, ClientConfig, EMBEDDED_CLIENT_CONFIG_JSON};
        use crate::auth::keychain::CLIENT_CONFIG_CACHE_KEY;

        let portal_server = MockServer::start().await;
        let anisette_server = MockServer::start().await;

        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "X-Apple-I-MD": "OTP",
                "X-Apple-I-MD-M": "MID"
            })))
            .mount(&anisette_server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(".*listTeams\\.action"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes({
                let mut expired_ent = plist::Dictionary::new();
                expired_ent.insert("teamId".into(), plist::Value::String("ENT_OLD".into()));
                expired_ent.insert("name".into(), plist::Value::String("Acme Enterprise".into()));
                expired_ent.insert("type".into(), plist::Value::String("In-House".into()));
                expired_ent.insert("status".into(), plist::Value::String("expired".into()));

                let mut paid = plist::Dictionary::new();
                paid.insert("teamId".into(), plist::Value::String("ORG_PAID".into()));
                paid.insert("name".into(), plist::Value::String("Studio LLC".into()));
                paid.insert("type".into(), plist::Value::String("Company/Organization".into()));
                paid.insert("status".into(), plist::Value::String("active".into()));

                let mut free = plist::Dictionary::new();
                free.insert("teamId".into(), plist::Value::String("FREE_PERS".into()));
                free.insert("name".into(), plist::Value::String("Personal Team".into()));
                free.insert("type".into(), plist::Value::String("Individual".into()));
                free.insert("status".into(), plist::Value::String("active".into()));

                let mut d = plist::Dictionary::new();
                d.insert("resultCode".into(), plist::Value::Integer(0.into()));
                d.insert(
                    "teams".into(),
                    plist::Value::Array(vec![
                        plist::Value::Dictionary(expired_ent),
                        plist::Value::Dictionary(paid),
                        plist::Value::Dictionary(free),
                    ]),
                );
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                buf
            }))
            .mount(&portal_server)
            .await;

        let mut cfg: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).unwrap();
        cfg.endpoints.get_mut("developerPortal").unwrap().url =
            format!("{}/services/QH65B2", portal_server.uri());
        cfg.anisette_nodes = vec![AnisetteNodeConfig {
            id: "mock".into(),
            name: "Mock".into(),
            url: anisette_server.uri(),
            platform: "windows".into(),
            protocol: "v1".into(),
            priority: 1,
            health_path: "/".into(),
            timeout_ms: 2000,
            enabled: true,
        }];

        let keychain = Arc::new(MemoryKeychainStore::new());
        keychain
            .set_bytes(CLIENT_CONFIG_CACHE_KEY.to_string(), serde_json::to_vec(&cfg).unwrap())
            .unwrap();
        let mut state = UserAccountState::new_isolated("dev@example.com");
        state.adsid = Some("adsid".into());
        state.gs_tokens.insert(GS_APP_XCODE.into(), "tok".into());
        save_user_state(keychain.as_ref(), &state).unwrap();

        let anisette = Arc::new(AnisetteClient::new(keychain.clone(), None).unwrap());
        let portal = DeveloperPortalClient::new(anisette, keychain.clone()).unwrap();

        let teams = portal.list_teams("dev@example.com").await.unwrap();
        // Expired team filtered out; Personal Team sorted first
        assert_eq!(teams.len(), 2);
        assert_eq!(teams[0].team_id, "FREE_PERS");
        assert!(teams[0].is_free_personal);

        // Selecting Studio LLC makes it top priority
        portal.select_team("dev@example.com", "ORG_PAID").unwrap();
        let updated = portal.list_teams("dev@example.com").await.unwrap();
        assert_eq!(updated[0].team_id, "ORG_PAID");
        assert!(updated[0].selected);
    }

    #[tokio::test]
    async fn revokes_existing_cert_and_retries_on_7460() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};
        use crate::auth::anisette::{AnisetteNodeConfig, ClientConfig, EMBEDDED_CLIENT_CONFIG_JSON};
        use crate::auth::keychain::CLIENT_CONFIG_CACHE_KEY;

        let portal_server = MockServer::start().await;
        let anisette_server = MockServer::start().await;
        let revoked = Arc::new(AtomicBool::new(false));
        let revoked_check = revoked.clone();
        let revoked_for_csr = revoked.clone();

        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "X-Apple-I-MD": "OTP",
                "X-Apple-I-MD-M": "MID"
            })))
            .mount(&anisette_server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(".*listAllDevelopmentCerts\\.action"))
            .respond_with(move |_req: &Request| {
                let mut existing = plist::Dictionary::new();
                existing.insert("serialNumber".into(), plist::Value::String("EXT_CERT_7460".into()));
                existing.insert("machineName".into(), plist::Value::String("SideStore".into()));
                existing.insert("statusCode".into(), plist::Value::Integer(0.into()));
                let mut d = plist::Dictionary::new();
                d.insert("resultCode".into(), plist::Value::Integer(0.into()));
                d.insert(
                    "certificates".into(),
                    plist::Value::Array(vec![plist::Value::Dictionary(existing)]),
                );
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                ResponseTemplate::new(200).set_body_bytes(buf)
            })
            .mount(&portal_server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(".*revokeDevelopmentCert\\.action"))
            .respond_with(move |req: &Request| {
                let body = plist::Value::from_reader(Cursor::new(&req.body)).unwrap();
                let serial = body
                    .as_dictionary()
                    .and_then(|d| d.get("serialNumber"))
                    .and_then(|v| v.as_string());
                if serial == Some("EXT_CERT_7460") {
                    revoked_check.store(true, Ordering::SeqCst);
                }
                let mut d = plist::Dictionary::new();
                d.insert("resultCode".into(), plist::Value::Integer(0.into()));
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                ResponseTemplate::new(200).set_body_bytes(buf)
            })
            .mount(&portal_server)
            .await;

        let kp = rcgen::KeyPair::generate().unwrap();
        let cert_der = rcgen::CertificateParams::new(vec!["zerostore".into()])
            .unwrap()
            .self_signed(&kp)
            .unwrap()
            .der()
            .to_vec();

        Mock::given(method("POST"))
            .and(path_regex(".*submitDevelopmentCSR\\.action"))
            .respond_with(move |_req: &Request| {
                let mut d = plist::Dictionary::new();
                if !revoked_for_csr.load(Ordering::SeqCst) {
                    d.insert("resultCode".into(), plist::Value::Integer(7460.into()));
                    d.insert(
                        "userString".into(),
                        plist::Value::String("You already have a current iOS Development certificate".into()),
                    );
                } else {
                    let mut cert_req = plist::Dictionary::new();
                    cert_req.insert("certContent".into(), plist::Value::Data(cert_der.clone()));
                    d.insert("resultCode".into(), plist::Value::Integer(0.into()));
                    d.insert("certRequest".into(), plist::Value::Dictionary(cert_req));
                }
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                ResponseTemplate::new(200).set_body_bytes(buf)
            })
            .mount(&portal_server)
            .await;

        let mut cfg: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).unwrap();
        cfg.endpoints.get_mut("developerPortal").unwrap().url =
            format!("{}/services/QH65B2", portal_server.uri());
        cfg.anisette_nodes = vec![AnisetteNodeConfig {
            id: "mock".into(),
            name: "Mock".into(),
            url: anisette_server.uri(),
            platform: "windows".into(),
            protocol: "v1".into(),
            priority: 1,
            health_path: "/".into(),
            timeout_ms: 2000,
            enabled: true,
        }];

        let keychain = Arc::new(MemoryKeychainStore::new());
        keychain
            .set_bytes(CLIENT_CONFIG_CACHE_KEY.to_string(), serde_json::to_vec(&cfg).unwrap())
            .unwrap();
        let mut state = UserAccountState::new_isolated("dev7460@example.com");
        state.adsid = Some("adsid".into());
        state.gs_tokens.insert(GS_APP_XCODE.into(), "tok".into());
        // The 7460 revoke-and-retry recovery rotates a foreign cert, so it only
        // runs once the user has explicitly unlocked cert rotation.
        state.allow_cert_rotation = true;
        save_user_state(keychain.as_ref(), &state).unwrap();

        let anisette = Arc::new(AnisetteClient::new(keychain.clone(), None).unwrap());
        let portal = DeveloperPortalClient::new(anisette, keychain.clone()).unwrap();

        let (cert, reused) = portal
            .ensure_development_certificate("dev7460@example.com", "TEAM7460")
            .await
            .unwrap();
        assert!(!reused);
        assert!(revoked.load(Ordering::SeqCst));
        assert!(cert.cert_pem.contains("BEGIN CERTIFICATE"));
    }

    #[tokio::test]
    async fn portal_1100_clears_stale_tokens_while_preserving_adi_and_cert() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        use crate::auth::anisette::{AnisetteNodeConfig, ClientConfig, EMBEDDED_CLIENT_CONFIG_JSON};
        use crate::auth::keychain::CLIENT_CONFIG_CACHE_KEY;

        let portal_server = MockServer::start().await;
        let anisette_server = MockServer::start().await;

        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "X-Apple-I-MD": "OTP",
                "X-Apple-I-MD-M": "MID"
            })))
            .mount(&anisette_server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(".*listTeams\\.action"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes({
                let mut d = plist::Dictionary::new();
                d.insert("resultCode".into(), plist::Value::Integer(1100.into()));
                d.insert(
                    "userString".into(),
                    plist::Value::String("Your session has expired. Please log in.".into()),
                );
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                buf
            }))
            .mount(&portal_server)
            .await;

        let mut cfg: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).unwrap();
        cfg.endpoints.get_mut("developerPortal").unwrap().url =
            format!("{}/services/QH65B2", portal_server.uri());
        cfg.anisette_nodes = vec![AnisetteNodeConfig {
            id: "mock".into(),
            name: "Mock".into(),
            url: anisette_server.uri(),
            platform: "macos".into(),
            protocol: "v1".into(),
            priority: 1,
            health_path: "/".into(),
            timeout_ms: 2000,
            enabled: true,
        }];

        let keychain = Arc::new(MemoryKeychainStore::new());
        keychain
            .set_bytes(CLIENT_CONFIG_CACHE_KEY.to_string(), serde_json::to_vec(&cfg).unwrap())
            .unwrap();
        let mut state = UserAccountState::new_isolated("expired@example.com");
        state.adsid = Some("ADSID".into());
        state.gs_tokens.insert(GS_APP_XCODE.into(), "STALE_TOK".into());
        state.adi_pb = Some(vec![7, 8, 9]);
        state.cached_cert_pem = Some("CERT".into());
        state.cached_key_pem = Some("KEY".into());
        save_user_state(keychain.as_ref(), &state).unwrap();

        let anisette = Arc::new(AnisetteClient::new(keychain.clone(), None).unwrap());
        let portal = DeveloperPortalClient::new(anisette, keychain.clone()).unwrap();

        let err = portal
            .list_teams("expired@example.com")
            .await
            .expect_err("must surface 1100");
        assert!(matches!(err, ZeroStoreError::Portal { code: 1100, .. }));

        let after = load_or_create_user_state(keychain.as_ref(), "expired@example.com").unwrap();
        assert!(after.adsid.is_none());
        assert!(after.gs_tokens.is_empty());
        assert_eq!(after.adi_pb, Some(vec![7, 8, 9]));
        assert_eq!(after.cached_cert_pem.as_deref(), Some("CERT"));
    }

    #[tokio::test]
    async fn portal_1100_silently_renews_xcode_apptoken_and_retries_without_password() {
        use aes_gcm::{AeadInPlace, AesGcm, Nonce};
        use aes::cipher::consts::U16;
        use std::sync::atomic::{AtomicBool, Ordering};
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};
        use crate::auth::anisette::{AnisetteNodeConfig, ClientConfig, EMBEDDED_CLIENT_CONFIG_JSON};
        use crate::auth::keychain::CLIENT_CONFIG_CACHE_KEY;

        let portal_server = MockServer::start().await;
        let gsa_server = MockServer::start().await;
        let anisette_server = MockServer::start().await;
        let renewed = Arc::new(AtomicBool::new(false));
        let renewed_flag = renewed.clone();

        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "X-Apple-I-MD": "OTP",
                "X-Apple-I-MD-M": "MID"
            })))
            .mount(&anisette_server)
            .await;

        let session_key = vec![0x44u8; 32];
        let sk_for_mock = session_key.clone();
        Mock::given(method("POST"))
            .and(path("/grandslam/GsService2"))
            .respond_with(move |_req: &Request| {
                renewed_flag.store(true, Ordering::SeqCst);
                let mut xcode_entry = plist::Dictionary::new();
                xcode_entry.insert(
                    "token".into(),
                    plist::Value::String("FRESH_XCODE_TOK".into()),
                );
                let mut t_dict = plist::Dictionary::new();
                t_dict.insert(GS_APP_XCODE.into(), plist::Value::Dictionary(xcode_entry));
                let mut plain_dict = plist::Dictionary::new();
                plain_dict.insert("status-code".into(), plist::Value::Integer(200.into()));
                plain_dict.insert("t".into(), plist::Value::Dictionary(t_dict));
                let mut plain_xml = Vec::new();
                plist::Value::Dictionary(plain_dict)
                    .to_writer_xml(&mut plain_xml)
                    .unwrap();

                let iv = [0x33u8; 16];
                let cipher = <AesGcm<aes::Aes256, U16> as aes_gcm::KeyInit>::new(
                    aes_gcm::Key::<AesGcm<aes::Aes256, U16>>::from_slice(&sk_for_mock),
                );
                let mut enc = plain_xml;
                cipher
                    .encrypt_in_place(Nonce::<U16>::from_slice(&iv), b"XYZ", &mut enc)
                    .unwrap();
                let mut et = Vec::new();
                et.extend_from_slice(b"XYZ");
                et.extend_from_slice(&iv);
                et.extend_from_slice(&enc);

                let mut resp_dict = plist::Dictionary::new();
                resp_dict.insert("et".into(), plist::Value::Data(et));
                let mut root = plist::Dictionary::new();
                root.insert("Response".into(), plist::Value::Dictionary(resp_dict));
                let mut out = Vec::new();
                plist::Value::Dictionary(root).to_writer_xml(&mut out).unwrap();
                ResponseTemplate::new(200).set_body_bytes(out)
            })
            .mount(&gsa_server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(".*listTeams\\.action"))
            .respond_with(move |req: &Request| {
                let tok = req
                    .headers
                    .get("X-Apple-GS-Token")
                    .and_then(|v| v.to_str().ok());
                let mut d = plist::Dictionary::new();
                if tok == Some("FRESH_XCODE_TOK") {
                    let mut team = plist::Dictionary::new();
                    team.insert("teamId".into(), plist::Value::String("TEAM_RENEW".into()));
                    team.insert("name".into(), plist::Value::String("Personal Team".into()));
                    team.insert("type".into(), plist::Value::String("Individual".into()));
                    team.insert("status".into(), plist::Value::String("active".into()));
                    d.insert("resultCode".into(), plist::Value::Integer(0.into()));
                    d.insert(
                        "teams".into(),
                        plist::Value::Array(vec![plist::Value::Dictionary(team)]),
                    );
                } else {
                    d.insert("resultCode".into(), plist::Value::Integer(1100.into()));
                    d.insert(
                        "userString".into(),
                        plist::Value::String("Your session has expired. Please log in.".into()),
                    );
                }
                let mut buf = Vec::new();
                plist::Value::Dictionary(d).to_writer_xml(&mut buf).unwrap();
                ResponseTemplate::new(200).set_body_bytes(buf)
            })
            .mount(&portal_server)
            .await;

        let mut cfg: ClientConfig = serde_json::from_str(EMBEDDED_CLIENT_CONFIG_JSON).unwrap();
        cfg.endpoints.get_mut("developerPortal").unwrap().url =
            format!("{}/services/QH65B2", portal_server.uri());
        cfg.endpoints.get_mut("GsService2").unwrap().url =
            format!("{}/grandslam/GsService2", gsa_server.uri());
        cfg.anisette_nodes = vec![AnisetteNodeConfig {
            id: "mock".into(),
            name: "Mock".into(),
            url: anisette_server.uri(),
            platform: "macos".into(),
            protocol: "v1".into(),
            priority: 1,
            health_path: "/".into(),
            timeout_ms: 2000,
            enabled: true,
        }];

        let keychain = Arc::new(MemoryKeychainStore::new());
        keychain
            .set_bytes(CLIENT_CONFIG_CACHE_KEY.to_string(), serde_json::to_vec(&cfg).unwrap())
            .unwrap();
        let mut state = UserAccountState::new_isolated("renew@example.com");
        state.adsid = Some("ADSID".into());
        state.idms_token = Some("IDMS".into());
        state.session_key = Some(session_key);
        state.gs_cookie = Some(vec![1, 2, 3, 4]);
        state.gs_tokens.insert(GS_APP_XCODE.into(), "OLD_EXPIRED_TOK".into());
        save_user_state(keychain.as_ref(), &state).unwrap();

        let anisette = Arc::new(AnisetteClient::new(keychain.clone(), None).unwrap());
        let gs = Arc::new(GrandSlamClient::new(anisette.clone(), keychain.clone()).unwrap());
        let portal = DeveloperPortalClient::new(anisette, keychain.clone())
            .unwrap()
            .with_grandslam(gs);

        let teams = portal.list_teams("renew@example.com").await.unwrap();
        assert!(renewed.load(Ordering::SeqCst));
        assert_eq!(teams.len(), 1);
        assert_eq!(teams[0].team_id, "TEAM_RENEW");

        let after = load_or_create_user_state(keychain.as_ref(), "renew@example.com").unwrap();
        assert_eq!(
            after.gs_tokens.get(GS_APP_XCODE).map(String::as_str),
            Some("FRESH_XCODE_TOK")
        );
    }
}
