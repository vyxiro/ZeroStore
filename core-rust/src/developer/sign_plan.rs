//! Pre/post-signing gate: dry-run App-ID budget planning and post-sign bundle
//! verification. Neither touches GrandSlam auth, `adi.pb`, or the signer.
//!
//! - [`build_sign_plan`] inspects an `.ipa` *before* any portal call, marks each
//!   nested extension `keep`/`strip`, and fails when the kept bundle count would
//!   exceed the free account's remaining weekly App IDs.
//! - [`verify_signed_bundle`] inspects an unpacked `.app` *after* signing and
//!   fails locally on a missing `embedded.mobileprovision`, an
//!   `application-identifier` mismatch, `\` inside `CodeResources`, or an
//!   embedded certificate serial that differs from the expected one.
//! - Accepted plans are persisted by `(original_bundle_id, version)` so a later
//!   refresh can reuse the same decisions instead of guessing.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::portal::{normalize_serial, parse_x509_serial_and_expiry};
use super::signer::{extract_entitlements_xml_from_profile, profile_plist_dict};
use crate::error::{Result, ZeroStoreError};

/// Keychain key holding the JSON array of accepted [`SignPlan`]s.
pub const SIGN_PLANS_KEY: &str = "zerostore.sign_plans";
/// Maximum number of accepted plans retained (oldest evicted first).
const SIGN_PLANS_CAP: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct SignOverrides {
    /// Rewrites the parent `CFBundleIdentifier` (mirrors `SignConfig.custom_bundle_id`).
    pub custom_bundle_id: Option<String>,
    /// `PlugIns/*.appex`-style relative paths to strip before signing.
    pub strip_extensions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct SignPlanEntry {
    /// Parent bundle is `""`; extensions use paths like `PlugIns/Widget.appex`.
    pub relative_path: String,
    pub original_bundle_id: String,
    pub target_bundle_id: String,
    pub keep: bool,
    /// `true` when `target_bundle_id` is already in the registered App ID list.
    pub app_id_reused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct SignPlan {
    pub original_bundle_id: String,
    pub version: String,
    pub app_name: String,
    pub target_bundle_id: String,
    pub entries: Vec<SignPlanEntry>,
    pub new_app_ids: u32,
    pub reused_app_ids: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct VerifyIssue {
    /// `"error"` blocks the install; `"warning"` is informational.
    pub severity: String,
    /// Stable machine code, e.g. `missing_profile`, `cert_serial_mismatch`.
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct VerifyReport {
    pub ok: bool,
    pub issues: Vec<VerifyIssue>,
}

/// Builds a dry-run signing plan for an `.ipa` without touching the portal.
///
/// `registered_app_ids` are the App IDs already registered on the team (from
/// `listAppIds`); everything else counts as a *new* App ID against
/// `remaining_app_ids`, the free account's weekly budget headroom.
pub fn build_sign_plan(
    ipa_path: &Path,
    overrides: Option<SignOverrides>,
    registered_app_ids: &[String],
    remaining_app_ids: u32,
) -> Result<SignPlan> {
    let meta = super::signer::inspect_ipa(ipa_path)?;
    let overrides = overrides.unwrap_or(SignOverrides {
        custom_bundle_id: None,
        strip_extensions: Vec::new(),
    });

    let target_root = overrides
        .custom_bundle_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&meta.bundle_id)
        .to_string();

    let nested = super::signer::inspect_ipa_extensions(ipa_path, Some(&target_root))?;

    let mut entries = vec![SignPlanEntry {
        relative_path: String::new(),
        original_bundle_id: meta.bundle_id.clone(),
        target_bundle_id: target_root.clone(),
        keep: true,
        app_id_reused: registered_app_ids.iter().any(|id| id == &target_root),
    }];
    for ext in &nested {
        let keep = !overrides
            .strip_extensions
            .iter()
            .any(|p| p.trim() == ext.relative_path);
        entries.push(SignPlanEntry {
            relative_path: ext.relative_path.clone(),
            original_bundle_id: String::new(),
            target_bundle_id: ext.bundle_id.clone(),
            keep,
            app_id_reused: registered_app_ids.iter().any(|id| id == &ext.bundle_id),
        });
    }

    let new_app_ids = entries
        .iter()
        .filter(|e| e.keep && !e.app_id_reused)
        .count() as u32;
    let reused_app_ids = entries
        .iter()
        .filter(|e| e.keep && e.app_id_reused)
        .count() as u32;

    if new_app_ids > remaining_app_ids {
        return Err(ZeroStoreError::InvalidInput {
            message: format!(
                "[sign_plan] App ID budget exceeded: signing '{}' v{} needs {} new App ID(s) but only {} remain this week. Strip extensions or reuse existing App IDs.",
                meta.bundle_id, meta.version, new_app_ids, remaining_app_ids
            ),
        });
    }

    Ok(SignPlan {
        original_bundle_id: meta.bundle_id,
        version: meta.version,
        app_name: meta.app_name,
        target_bundle_id: target_root,
        entries,
        new_app_ids,
        reused_app_ids,
    })
}

/// Verifies an unpacked, already-signed `.app` directory before `installd` sees it.
pub fn verify_signed_bundle(app_dir: &Path, expected_cert_serial: &str) -> VerifyReport {
    let mut issues: Vec<VerifyIssue> = Vec::new();
    let mut bundles: Vec<(String, PathBuf)> = vec![(String::new(), app_dir.to_path_buf())];
    bundles.extend(nested_bundle_dirs(app_dir));

    let expected = normalize_serial(expected_cert_serial);

    // Every bundle in one signed app is provisioned under a single team. Read
    // the team from the parent profile so a nested profile minted by another
    // Apple ID/team is rejected locally instead of by `amfid` on launch.
    let expected_team = bundles
        .first()
        .and_then(|(_, dir)| read_profile_bytes(dir).ok())
        .as_deref()
        .and_then(entitlement_application_identifier)
        .and_then(|app_id| app_id.split('.').next().map(str::to_string));

    for (relative_path, bundle_dir) in &bundles {
        let label = if relative_path.is_empty() {
            "parent".to_string()
        } else {
            relative_path.clone()
        };

        // 1. Embedded provisioning profile must exist and be parseable.
        let profile_path = bundle_dir.join("embedded.mobileprovision");
        let Some(profile_bytes) = fs::read(&profile_path).ok() else {
            issues.push(VerifyIssue {
                severity: "error".into(),
                code: "missing_profile".into(),
                detail: format!("{label}: embedded.mobileprovision is missing"),
            });
            continue;
        };
        let profile_dict = match profile_plist_dict(&profile_bytes) {
            Ok(Some(dict)) => dict,
            _ => {
                issues.push(VerifyIssue {
                    severity: "error".into(),
                    code: "profile_unreadable".into(),
                    detail: format!("{label}: embedded.mobileprovision has no plist payload"),
                });
                continue;
            }
        };

        // 2. application-identifier must authorize this bundle's own ID.
        let info_plist = match read_info_plist_bundle_id(bundle_dir) {
            Ok(Some(id)) => id,
            Ok(None) => {
                issues.push(VerifyIssue {
                    severity: "error".into(),
                    code: "info_plist_missing_bundle_id".into(),
                    detail: format!("{label}: Info.plist is missing CFBundleIdentifier"),
                });
                continue;
            }
            Err(e) => {
                issues.push(VerifyIssue {
                    severity: "error".into(),
                    code: "info_plist_unreadable".into(),
                    detail: format!("{label}: {e}"),
                });
                continue;
            }
        };
        match entitlement_application_identifier(&profile_bytes) {
            Some(app_id) => {
                // `application-identifier` is `<TEAMID>.<bundle.id>`; the team
                // prefix never contains a dot, so `"TEAM42." + bundle` must not
                // pass for a bundle signed under `TEAM99`.
                let suffix = format!(".{info_plist}");
                let authorized = match app_id.strip_suffix(&suffix) {
                    Some(team_prefix) => {
                        !team_prefix.is_empty()
                            && !team_prefix.trim_end_matches(".*").contains('.')
                    }
                    None => app_id == info_plist,
                };
                if !authorized {
                    issues.push(VerifyIssue {
                        severity: "error".into(),
                        code: "application_identifier_mismatch".into(),
                        detail: format!(
                            "{label}: profile authorizes '{app_id}' but bundle ID is '{info_plist}'"
                        ),
                    });
                }

                if let Some(team) = &expected_team {
                    let bundle_team = app_id.split('.').next().unwrap_or("");
                    if bundle_team != team {
                        issues.push(VerifyIssue {
                            severity: "error".into(),
                            code: "team_mismatch".into(),
                            detail: format!(
                                "{label}: profile is provisioned for team '{bundle_team}' but the app's signing identity is team '{team}'"
                            ),
                        });
                    }
                }
            }
            None => {
                issues.push(VerifyIssue {
                    severity: "error".into(),
                    code: "application_identifier_missing".into(),
                    detail: format!("{label}: profile has no Entitlements/application-identifier"),
                });
            }
        }

        // 3. Embedded certificate serial must match the identity we signed with.
        if let Some(serial) = profile_cert_serial(&profile_dict) {
            if !expected.is_empty() && normalize_serial(&serial) != expected {
                issues.push(VerifyIssue {
                    severity: "error".into(),
                    code: "cert_serial_mismatch".into(),
                    detail: format!(
                        "{label}: profile cert serial {serial} does not match expected {expected_cert_serial}"
                    ),
                });
            }
        } else {
            issues.push(VerifyIssue {
                severity: "error".into(),
                code: "profile_cert_missing".into(),
                detail: format!("{label}: profile has no developerCertificates entry"),
            });
        }

        // 4. Code signature resources must exist and never contain `\`.
        let code_resources = bundle_dir.join("_CodeSignature").join("CodeResources");
        match fs::read_to_string(&code_resources) {
            Ok(contents) => {
                if contents.contains('\\') {
                    issues.push(VerifyIssue {
                        severity: "error".into(),
                        code: "code_resources_backslash".into(),
                        detail: format!("{label}: CodeResources contains a Windows '\\' separator"),
                    });
                }
            }
            Err(_) => {
                issues.push(VerifyIssue {
                    severity: "error".into(),
                    code: "code_resources_missing".into(),
                    detail: format!("{label}: _CodeSignature/CodeResources is missing (unsigned?)"),
                });
            }
        }
    }

    let ok = issues.iter().all(|i| i.severity != "error");
    VerifyReport { ok, issues }
}

/// Convenience wrapper: unpacks a signed `.ipa`, locates `Payload/*.app`, and
/// runs [`verify_signed_bundle`] on it (including every kept nested bundle).
pub fn verify_signed_ipa(
    ipa_path: &Path,
    expected_cert_serial: &str,
) -> Result<VerifyReport> {
    let work_dir = super::signer::tempfile_work_dir()?;
    let result = (|| {
        super::signer::extract_zip_safely(ipa_path, &work_dir)?;
        let payload_dir = work_dir.join("Payload");
        let app_dir = find_app_bundle_dir(&payload_dir)?;
        Ok(verify_signed_bundle(&app_dir, expected_cert_serial))
    })();
    let _ = fs::remove_dir_all(&work_dir);
    result
}

// ---------------------------------------------------------------------------
// Persistence of accepted plans
// ---------------------------------------------------------------------------

pub(crate) fn load_sign_plans(store: &dyn crate::auth::keychain::KeychainStore) -> Vec<SignPlan> {
    store
        .get_bytes(SIGN_PLANS_KEY.to_string())
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice::<Vec<SignPlan>>(&bytes).ok())
        .unwrap_or_default()
}

pub(crate) fn save_sign_plans(
    store: &dyn crate::auth::keychain::KeychainStore,
    plans: &[SignPlan],
) -> Result<()> {
    let bytes = serde_json::to_vec(plans)?;
    store.set_bytes(SIGN_PLANS_KEY.to_string(), bytes)?;
    Ok(())
}

/// Upserts a plan keyed by `(original_bundle_id, version)`, keeping the newest
/// [`SIGN_PLANS_CAP`] entries so the store cannot grow without bound.
pub(crate) fn upsert_sign_plan(store: &dyn crate::auth::keychain::KeychainStore, plan: SignPlan) {
    let mut plans = load_sign_plans(store);
    plans.retain(|p| {
        !(p.original_bundle_id == plan.original_bundle_id && p.version == plan.version)
    });
    plans.insert(0, plan);
    plans.truncate(SIGN_PLANS_CAP);
    let _ = save_sign_plans(store, &plans);
}

pub(crate) fn find_sign_plan(
    store: &dyn crate::auth::keychain::KeychainStore,
    original_bundle_id: &str,
    version: &str,
) -> Option<SignPlan> {
    load_sign_plans(store).into_iter().find(|p| {
        p.original_bundle_id == original_bundle_id && p.version == version
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Recursively finds nested `PlugIns/*.appex`, `Extensions/*.appex`, and
/// `Watch/*.app` directories under an unpacked `.app`, mirroring the IPA
/// inspector's bundle predicate.
fn nested_bundle_dirs(app_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![(String::new(), app_dir.to_path_buf())];
    while let Some((rel, dir)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let is_bundle = (name.ends_with(".appex") || name.ends_with(".app"))
                && (child_rel.starts_with("PlugIns/")
                    || child_rel.starts_with("Extensions/")
                    || child_rel.starts_with("Watch/"));
            if is_bundle {
                out.push((child_rel.clone(), path.clone()));
            }
            stack.push((child_rel, path));
        }
    }
    out.sort();
    out
}

fn read_profile_bytes(bundle_dir: &Path) -> Result<Vec<u8>> {
    fs::read(bundle_dir.join("embedded.mobileprovision")).map_err(|e| {
        ZeroStoreError::Signing {
            message: format!("Failed reading embedded.mobileprovision: {e}"),
        }
    })
}

fn read_info_plist_bundle_id(bundle_dir: &Path) -> Result<Option<String>> {
    let bytes = fs::read(bundle_dir.join("Info.plist")).map_err(|e| ZeroStoreError::Signing {
        message: format!("Failed reading Info.plist: {e}"),
    })?;
    let value =
        plist::Value::from_reader(std::io::Cursor::new(&bytes)).map_err(|e| {
            ZeroStoreError::Signing {
                message: format!("Info.plist is not valid plist: {e}"),
            }
        })?;
    Ok(value
        .as_dictionary()
        .and_then(|d| d.get("CFBundleIdentifier"))
        .and_then(|v| v.as_string())
        .map(str::to_string))
}

/// Pulls `Entitlements.application-identifier` out of a `.mobileprovision`.
fn entitlement_application_identifier(profile_bytes: &[u8]) -> Option<String> {
    let xml = extract_entitlements_xml_from_profile(profile_bytes).ok()??;
    let value = plist::Value::from_reader(std::io::Cursor::new(xml.as_bytes())).ok()?;
    value
        .as_dictionary()
        .and_then(|d| d.get("application-identifier"))
        .and_then(|v| v.as_string())
        .map(str::to_string)
}

/// Serial of the first `developerCertificates` entry in a profile.
fn profile_cert_serial(profile_dict: &plist::Dictionary) -> Option<String> {
    let certs = profile_dict.get("developerCertificates")?.as_array()?;
    let first = certs.first()?;
    let der = first.as_data()?;
    let (serial, _) = parse_x509_serial_and_expiry(der)?;
    Some(serial)
}

fn find_app_bundle_dir(payload_dir: &Path) -> Result<PathBuf> {
    let entries = fs::read_dir(payload_dir).map_err(|e| ZeroStoreError::Signing {
        message: format!("Signed IPA has no readable Payload directory: {e}"),
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.extension().and_then(|e| e.to_str()) == Some("app") {
            return Ok(path);
        }
    }
    Err(ZeroStoreError::Signing {
        message: "Signed IPA has no Payload/*.app bundle".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::keychain::MemoryKeychainStore;

    // -- IPA fixture --------------------------------------------------------

    const PARENT_INFO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.app</string>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
<key>CFBundleDisplayName</key><string>Demo App</string>
<key>CFBundleExecutable</key><string>DemoApp</string>
</dict></plist>"#;

    const WIDGET_INFO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.app.widget</string>
<key>CFBundleDisplayName</key><string>Demo Widget</string>
</dict></plist>"#;

    fn write_zip_entry(
        zip: &mut zip::ZipWriter<std::io::BufWriter<std::fs::File>>,
        name: &str,
        body: &[u8],
    ) {
        use zip::write::SimpleFileOptions;
        zip.start_file(name, SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(zip, body).unwrap();
    }

    fn fixture_ipa() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let ipa = dir.path().join("demo.ipa");
        let file = std::fs::File::create(&ipa).unwrap();
        let mut zip = zip::ZipWriter::new(std::io::BufWriter::new(file));
        write_zip_entry(&mut zip, "Payload/App.app/Info.plist", PARENT_INFO.as_bytes());
        write_zip_entry(
            &mut zip,
            "Payload/App.app/PlugIns/Widget.appex/Info.plist",
            WIDGET_INFO.as_bytes(),
        );
        zip.finish().unwrap();
        (dir, ipa)
    }

    // -- build_sign_plan ----------------------------------------------------

    #[test]
    fn sign_plan_counts_parent_and_kept_extensions() {
        let (_dir, ipa) = fixture_ipa();
        let plan = build_sign_plan(&ipa, None, &[], 10).unwrap();
        assert_eq!(plan.original_bundle_id, "com.example.app");
        assert_eq!(plan.target_bundle_id, "com.example.app");
        assert_eq!(plan.version, "1.2.3");
        assert_eq!(plan.entries.len(), 2);
        assert_eq!(plan.new_app_ids, 2);
        assert_eq!(plan.reused_app_ids, 0);
        assert!(plan.entries[0].keep);
        assert!(plan.entries[1].keep);
    }

    #[test]
    fn sign_plan_fails_when_budget_is_too_small() {
        let (_dir, ipa) = fixture_ipa();
        let err = build_sign_plan(&ipa, None, &[], 1).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("App ID budget exceeded"), "unexpected: {msg}");
        assert!(msg.contains("needs 2 new App ID"), "unexpected: {msg}");
    }

    #[test]
    fn sign_plan_strips_extensions_and_rewrites_ids() {
        let (_dir, ipa) = fixture_ipa();
        let overrides = SignOverrides {
            custom_bundle_id: Some("com.zerostore.demo".into()),
            strip_extensions: vec!["PlugIns/Widget.appex".into()],
        };
        let plan = build_sign_plan(&ipa, Some(overrides), &[], 10).unwrap();
        assert_eq!(plan.target_bundle_id, "com.zerostore.demo");
        assert_eq!(plan.new_app_ids, 1, "stripped widget must not cost an App ID");
        let widget = plan
            .entries
            .iter()
            .find(|e| e.relative_path == "PlugIns/Widget.appex")
            .unwrap();
        assert!(!widget.keep);
    }

    #[test]
    fn sign_plan_marks_registered_app_ids_as_reused() {
        let (_dir, ipa) = fixture_ipa();
        let registered = vec![
            "com.example.app".to_string(),
            "com.example.app.widget".to_string(),
        ];
        let plan = build_sign_plan(&ipa, None, &registered, 10).unwrap();
        assert_eq!(plan.new_app_ids, 0);
        assert_eq!(plan.reused_app_ids, 2);
    }

    // -- persistence --------------------------------------------------------

    #[test]
    fn accepted_plans_round_trip_and_upsert_by_bundle_and_version() {
        let store = MemoryKeychainStore::new();
        let (_dir, ipa) = fixture_ipa();
        let plan = build_sign_plan(&ipa, None, &[], 10).unwrap();

        assert!(find_sign_plan(&store, "com.example.app", "1.2.3").is_none());
        upsert_sign_plan(&store, plan.clone());
        let found = find_sign_plan(&store, "com.example.app", "1.2.3").unwrap();
        assert_eq!(found.target_bundle_id, plan.target_bundle_id);
        assert_eq!(found.entries.len(), plan.entries.len());

        // A different version does not evict the original.
        let mut v2 = plan.clone();
        v2.version = "1.2.4".into();
        upsert_sign_plan(&store, v2);
        assert!(find_sign_plan(&store, "com.example.app", "1.2.3").is_some());
        assert!(find_sign_plan(&store, "com.example.app", "1.2.4").is_some());

        // Re-accepting the same key replaces instead of duplicating.
        upsert_sign_plan(&store, plan);
        let plans = load_sign_plans(&store);
        assert_eq!(plans.len(), 2);
    }

    // -- verify_signed_bundle ----------------------------------------------

    fn profile_xml(app_id: &str, cert_der_b64: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>UUID</key><string>11111111-2222-3333-4444-555555555555</string>
<key>ExpirationDate</key><date>2030-01-01T00:00:00Z</date>
<key>Entitlements</key><dict>
<key>application-identifier</key><string>{app_id}</string>
</dict>
<key>developerCertificates</key><array><data>{cert_der_b64}</data></array>
</dict></plist>"#
        )
    }

    fn code_resources() -> String {
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>files</key><dict/></dict></plist>"#
            .to_string()
    }

    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    /// Builds a signed-looking `.app` with a parent and one `.appex`, both
    /// carrying a profile whose embedded cert is a real self-signed certificate.
    fn fixture_signed_app(
        parent_app_id: &str,
        widget_app_id: &str,
        code_resources_body: Option<String>,
    ) -> (tempfile::TempDir, String) {
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["ZeroStore".into()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let cert_der = cert.der().as_ref().to_vec();
        let (serial, _) = super::super::portal::parse_x509_serial_and_expiry(&cert_der).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("App.app");
        fs::create_dir_all(app.join("PlugIns/Widget.appex/_CodeSignature")).unwrap();
        fs::create_dir_all(app.join("_CodeSignature")).unwrap();

        let code_resources_body =
            code_resources_body.unwrap_or_else(code_resources);

        fs::write(app.join("Info.plist"), PARENT_INFO).unwrap();
        fs::write(
            app.join("embedded.mobileprovision"),
            profile_xml(parent_app_id, &B64.encode(&cert_der)),
        )
        .unwrap();
        fs::write(
            app.join("_CodeSignature/CodeResources"),
            &code_resources_body,
        )
        .unwrap();

        fs::write(
            app.join("PlugIns/Widget.appex/Info.plist"),
            WIDGET_INFO,
        )
        .unwrap();
        fs::write(
            app.join("PlugIns/Widget.appex/embedded.mobileprovision"),
            profile_xml(widget_app_id, &B64.encode(&cert_der)),
        )
        .unwrap();
        fs::write(
            app.join("PlugIns/Widget.appex/_CodeSignature/CodeResources"),
            &code_resources_body,
        )
        .unwrap();

        (dir, serial)
    }

    #[test]
    fn verify_accepts_consistent_signed_bundle() {
        let (dir, serial) = fixture_signed_app(
            "TEAM99.com.example.app",
            "TEAM99.com.example.app.widget",
            None,
        );
        let report = verify_signed_bundle(&dir.path().join("App.app"), &serial);
        assert!(report.ok, "issues: {:?}", report.issues);
        assert!(report.issues.is_empty(), "issues: {:?}", report.issues);
    }

    #[test]
    fn verify_fails_when_extension_profile_is_missing() {
        let (dir, serial) =
            fixture_signed_app("TEAM99.com.example.app", "TEAM99.com.example.app.widget", None);
        fs::remove_file(
            dir.path()
                .join("App.app/PlugIns/Widget.appex/embedded.mobileprovision"),
        )
        .unwrap();
        let report = verify_signed_bundle(&dir.path().join("App.app"), &serial);
        assert!(!report.ok);
        assert!(report
            .issues
            .iter()
            .any(|i| i.code == "missing_profile" && i.detail.contains("PlugIns/Widget.appex")));
        // The parent itself is still clean.
        assert!(report.issues.len() == 1);
    }

    #[test]
    fn verify_fails_on_team_mismatch_between_parent_and_extension() {
        let (dir, serial) = fixture_signed_app(
            "TEAM99.com.example.app",
            "TEAM42.com.example.app.widget",
            None,
        );
        let report = verify_signed_bundle(&dir.path().join("App.app"), &serial);
        assert!(!report.ok);
        let team_issue = report
            .issues
            .iter()
            .find(|i| i.code == "team_mismatch")
            .expect("cross-team profile must be rejected locally");
        assert!(team_issue.detail.contains("TEAM42"), "detail: {}", team_issue.detail);
        assert!(team_issue.detail.contains("TEAM99"), "detail: {}", team_issue.detail);
    }

    #[test]
    fn verify_fails_on_backslash_in_code_resources() {
        let (dir, serial) = fixture_signed_app(
            "TEAM99.com.example.app",
            "TEAM99.com.example.app.widget",
            Some("<dict><key>a\\b</key><string/></dict>".to_string()),
        );
        let report = verify_signed_bundle(&dir.path().join("App.app"), &serial);
        assert!(!report.ok);
        assert_eq!(
            report
                .issues
                .iter()
                .filter(|i| i.code == "code_resources_backslash")
                .count(),
            2,
            "both parent and extension carry the bad CodeResources"
        );
    }

    #[test]
    fn verify_fails_on_cert_serial_mismatch() {
        let (dir, serial) = fixture_signed_app(
            "TEAM99.com.example.app",
            "TEAM99.com.example.app.widget",
            None,
        );
        assert!(!serial.is_empty());
        let report = verify_signed_bundle(&dir.path().join("App.app"), "DEADBEEF");
        assert!(!report.ok);
        assert!(report.issues.iter().any(|i| i.code == "cert_serial_mismatch"));
    }

    #[test]
    fn verify_fails_when_code_resources_is_absent() {
        let (dir, serial) =
            fixture_signed_app("TEAM99.com.example.app", "TEAM99.com.example.app.widget", None);
        fs::remove_file(dir.path().join("App.app/_CodeSignature/CodeResources")).unwrap();
        let report = verify_signed_bundle(&dir.path().join("App.app"), &serial);
        assert!(!report.ok);
        assert!(report
            .issues
            .iter()
            .any(|i| i.code == "code_resources_missing"));
    }
}
