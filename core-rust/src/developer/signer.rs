use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};

use apple_codesign::{SettingsScope, SigningSettings, UnifiedSigner};
use flate2::read::GzDecoder;
use goblin::mach::header::{MH_MAGIC_64};
use goblin::mach::Mach;
use serde::{Deserialize, Serialize};
use x509_certificate::{CapturedX509Certificate, InMemorySigningKeyPair};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{Result, ZeroStoreError};

const LC_LOAD_DYLIB: u32 = 0x0c;

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct IpaMetadata {
    pub app_name: String,
    pub bundle_id: String,
    pub version: String,
    pub build_version: String,
    pub executable_name: String,
    pub minimum_os_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct NestedExtensionInfo {
    pub relative_path: String,
    pub bundle_id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct SignConfig {
    pub input_ipa_path: String,
    pub output_ipa_path: String,
    pub custom_bundle_id: Option<String>,
    pub custom_display_name: Option<String>,
    pub tweak_paths: Vec<String>,
    pub mobileprovision_data: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
    pub team_id: Option<String>,
}

/// Inspects an `.ipa` archive and returns `Info.plist` metadata without extracting the full bundle.
pub fn inspect_ipa(ipa_path: &Path) -> Result<IpaMetadata> {
    let file = fs::File::open(ipa_path)?;
    let mut archive = ZipArchive::new(file).map_err(|e| ZeroStoreError::Signing {
        message: format!("Failed to open IPA archive: {e}"),
    })?;

    let info_entry_name = find_main_info_plist_entry(&archive)?;
    let mut entry = archive
        .by_name(&info_entry_name)
        .map_err(|e| ZeroStoreError::Signing {
            message: format!("Failed reading Info.plist from IPA: {e}"),
        })?;

    let mut bytes = Vec::new();
    entry.read_to_end(&mut bytes)?;
    let dict = plist::Value::from_reader(Cursor::new(&bytes))?
        .into_dictionary()
        .ok_or_else(|| ZeroStoreError::Signing {
            message: "Info.plist is not a dictionary".to_string(),
        })?;

    let app_name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
        .and_then(|v| v.as_string())
        .unwrap_or("Unknown App")
        .to_string();
    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .ok_or_else(|| ZeroStoreError::Signing {
            message: "Info.plist missing CFBundleIdentifier".to_string(),
        })?
        .to_string();
    let version = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .unwrap_or("1.0")
        .to_string();
    let build_version = dict
        .get("CFBundleVersion")
        .and_then(|v| v.as_string())
        .unwrap_or("1")
        .to_string();
    let executable_name = dict
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .ok_or_else(|| ZeroStoreError::Signing {
            message: "Info.plist missing CFBundleExecutable".to_string(),
        })?
        .to_string();
    let minimum_os_version = dict
        .get("MinimumOSVersion")
        .and_then(|v| v.as_string())
        .unwrap_or("16.0")
        .to_string();

    Ok(IpaMetadata {
        app_name,
        bundle_id,
        version,
        build_version,
        executable_name,
        minimum_os_version,
    })
}

/// Lists nested `.appex` and Watch `.app` extensions inside an `.ipa`, computing the target
/// child Bundle IDs if `target_root_bundle_id` rewrites the parent `CFBundleIdentifier`.
pub fn inspect_ipa_extensions(
    ipa_path: &Path,
    target_root_bundle_id: Option<&str>,
) -> Result<Vec<NestedExtensionInfo>> {
    let meta = inspect_ipa(ipa_path)?;
    let file = fs::File::open(ipa_path)?;
    let mut archive = ZipArchive::new(file).map_err(|e| ZeroStoreError::Signing {
        message: format!("Failed to open IPA archive: {e}"),
    })?;

    let main_info_entry = find_main_info_plist_entry(&archive)?;
    let app_prefix = main_info_entry
        .strip_suffix("Info.plist")
        .unwrap_or("Payload/App.app/");
    let final_root_id = target_root_bundle_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&meta.bundle_id);

    let candidate_names: Vec<String> = archive
        .file_names()
        .filter(|name| {
            name.starts_with(app_prefix)
                && *name != main_info_entry
                && name.ends_with("/Info.plist")
        })
        .map(str::to_string)
        .collect();

    let mut extensions = Vec::new();
    for entry_name in candidate_names {
        let Some(rel_plist) = entry_name.strip_prefix(app_prefix) else {
            continue;
        };
        let Some(rel_bundle) = rel_plist.strip_suffix("/Info.plist") else {
            continue;
        };
        if !(rel_bundle.starts_with("PlugIns/")
            || rel_bundle.starts_with("Extensions/")
            || rel_bundle.starts_with("Watch/"))
            || !(rel_bundle.ends_with(".appex") || rel_bundle.ends_with(".app"))
        {
            continue;
        }

        let mut bytes = Vec::new();
        if let Ok(mut entry) = archive.by_name(&entry_name) {
            let _ = entry.read_to_end(&mut bytes);
        }
        let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_reader(Cursor::new(&bytes)) else {
            continue;
        };
        let Some(orig_child_id) = dict.get("CFBundleIdentifier").and_then(|v| v.as_string()) else {
            continue;
        };
        let computed_id = if final_root_id != meta.bundle_id {
            compute_rewritten_child_bundle_id(
                orig_child_id,
                &meta.bundle_id,
                final_root_id,
                Path::new(rel_bundle),
            )
        } else {
            orig_child_id.to_string()
        };
        let display_name = dict
            .get("CFBundleDisplayName")
            .or_else(|| dict.get("CFBundleName"))
            .and_then(|v| v.as_string())
            .unwrap_or(&computed_id)
            .to_string();

        extensions.push(NestedExtensionInfo {
            relative_path: rel_bundle.to_string(),
            bundle_id: computed_id,
            display_name,
        });
    }

    Ok(extensions)
}

/// Unpacks an `.ipa`, rewrites Bundle IDs, injects `.dylib`/`.deb` tweaks into Mach-O binaries,
/// embeds `.mobileprovision`, signs the bundle with `apple-codesign`, and repacks the signed `.ipa`.
pub fn sign_and_repack_ipa(cfg: &SignConfig) -> Result<IpaMetadata> {
    sign_and_repack_ipa_with_extensions(cfg, &BTreeMap::new())
}

pub fn sign_and_repack_ipa_with_extensions(
    cfg: &SignConfig,
    extension_profiles: &BTreeMap<String, Vec<u8>>,
) -> Result<IpaMetadata> {
    let input_path = Path::new(&cfg.input_ipa_path);
    let output_path = Path::new(&cfg.output_ipa_path);

    if !input_path.is_file() {
        return Err(ZeroStoreError::InvalidInput {
            message: format!("Input IPA not found: {}", cfg.input_ipa_path),
        });
    }

    let work_dir = tempfile_work_dir()?;
    let result = sign_in_workdir(input_path, output_path, cfg, extension_profiles, &work_dir);
    let _ = fs::remove_dir_all(&work_dir);
    result
}

fn sign_in_workdir(
    input_path: &Path,
    output_path: &Path,
    cfg: &SignConfig,
    extension_profiles: &BTreeMap<String, Vec<u8>>,
    work_dir: &Path,
) -> Result<IpaMetadata> {
    extract_zip_safely(input_path, work_dir)?;

    let payload_dir = work_dir.join("Payload");
    let app_bundle_dir = find_app_bundle_dir(&payload_dir)?;
    let info_plist_path = app_bundle_dir.join("Info.plist");

    let mut info_dict = plist::Value::from_file(&info_plist_path)?
        .into_dictionary()
        .ok_or_else(|| ZeroStoreError::Signing {
            message: "Bundle Info.plist is not a dictionary".to_string(),
        })?;

    let original_bundle_id = info_dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .ok_or_else(|| ZeroStoreError::Signing {
            message: "Bundle Info.plist missing CFBundleIdentifier".to_string(),
        })?
        .to_string();

    let final_bundle_id = cfg
        .custom_bundle_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&original_bundle_id)
        .to_string();

    if final_bundle_id != original_bundle_id {
        info_dict.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(final_bundle_id.clone()),
        );
        rewrite_bg_task_identifiers(&mut info_dict, &original_bundle_id, &final_bundle_id);
        rewrite_nested_bundle_ids_recursive(
            &app_bundle_dir,
            &original_bundle_id,
            &final_bundle_id,
        )?;
    }

    // Reject stale/mismatched signing material before touching the bundle, so a revoked
    // certificate or a profile that predates the bundle-ID rewrite cannot produce an IPA
    // that installs but is killed at launch.
    validate_signing_material(
        &cfg.mobileprovision_data,
        &cfg.cert_pem,
        &final_bundle_id,
        cfg.team_id.as_deref(),
    )?;
    for (bundle_id, profile_bytes) in extension_profiles {
        // Profiles may also be keyed by relative path; only bundle-ID keys can be validated.
        if !bundle_id.contains('/') {
            validate_signing_material(
                profile_bytes,
                &cfg.cert_pem,
                bundle_id,
                cfg.team_id.as_deref(),
            )?;
        }
    }

    if let Some(custom_name) = cfg
        .custom_display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        info_dict.insert(
            "CFBundleDisplayName".into(),
            plist::Value::String(custom_name.to_string()),
        );
    }

    plist::Value::Dictionary(info_dict.clone()).to_file_xml(&info_plist_path)?;

    let exec_name = info_dict
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .ok_or_else(|| ZeroStoreError::Signing {
            message: "Bundle Info.plist missing CFBundleExecutable".to_string(),
        })?
        .to_string();
    let exec_path = app_bundle_dir.join(&exec_name);

    // Tweak injection (.dylib or .deb)
    if !cfg.tweak_paths.is_empty() {
        let frameworks_dir = app_bundle_dir.join("Frameworks");
        fs::create_dir_all(&frameworks_dir)?;

        let mut injected_dylib_names = Vec::new();
        for raw_tweak_path in &cfg.tweak_paths {
            let tweak_path = Path::new(raw_tweak_path);
            if !tweak_path.is_file() {
                return Err(ZeroStoreError::InvalidInput {
                    message: format!("Tweak file not found: {raw_tweak_path}"),
                });
            }

            let ext = tweak_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();

            if ext == "deb" {
                let extracted = extract_dylibs_from_deb(tweak_path, &frameworks_dir)?;
                injected_dylib_names.extend(extracted);
            } else if ext == "dylib" {
                let file_name = tweak_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| ZeroStoreError::Signing {
                        message: "Invalid dylib filename".to_string(),
                    })?
                    .to_string();
                fs::copy(tweak_path, frameworks_dir.join(&file_name))?;
                injected_dylib_names.push(file_name);
            } else {
                return Err(ZeroStoreError::InvalidInput {
                    message: format!("Unsupported tweak format (expected .dylib or .deb): {raw_tweak_path}"),
                });
            }
        }

        if !injected_dylib_names.is_empty() && exec_path.is_file() {
            let mut binary = fs::read(&exec_path)?;
            for dylib_name in &injected_dylib_names {
                let load_path = format!("@executable_path/Frameworks/{dylib_name}");
                binary = inject_lc_load_dylib(&binary, &load_path)?;
            }
            fs::write(&exec_path, &binary)?;
        }
    }

    // Embed provisioning profile & extract entitlements
    let embedded_profile_path = app_bundle_dir.join("embedded.mobileprovision");
    fs::write(&embedded_profile_path, &cfg.mobileprovision_data)?;

    let entitlements_xml = extract_entitlements_xml_from_profile(&cfg.mobileprovision_data)?;

    // Configure apple-codesign UnifiedSigner
    let signing_key =
        InMemorySigningKeyPair::from_pkcs8_pem(&cfg.key_pem).map_err(|e| ZeroStoreError::Signing {
            message: format!("Invalid signing private key PEM: {e}"),
        })?;
    let signing_cert =
        CapturedX509Certificate::from_pem(&cfg.cert_pem).map_err(|e| ZeroStoreError::Signing {
            message: format!("Invalid signing certificate PEM: {e}"),
        })?;

    let mut settings = SigningSettings::default();
    settings.set_signing_key(&signing_key, signing_cert);
    // Apple's codesign embeds the WWDR intermediate (and Apple root) in the CMS
    // signature. iOS 17+ AMFI/CoreTrust rejects signatures that only carry the
    // leaf certificate with "Unrecoverable CT signature issue", even when the
    // certificate itself is valid and trusted.
    settings.chain_apple_certificates();
    if let Some(team_id) = &cfg.team_id {
        settings.set_team_id(team_id);
    } else {
        settings.set_team_id_from_signing_certificate();
    }
    if let Some(ent_xml) = entitlements_xml {
        settings
            .set_entitlements_xml(SettingsScope::Main, ent_xml)
            .map_err(|e| ZeroStoreError::Signing {
                message: format!("Failed setting bundle entitlements: {e}"),
            })?;
    }

    embed_extension_profiles_recursive(
        &app_bundle_dir,
        &app_bundle_dir,
        extension_profiles,
        &mut settings,
        "",
    )?;

    let signer = UnifiedSigner::new(settings);
    signer
        .sign_bundle(&app_bundle_dir, &app_bundle_dir)
        .map_err(|e| ZeroStoreError::Signing {
            message: format!("Bundle code signing failed: {e}"),
        })?;

    // Re-pack signed Payload/*.app into output IPA
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    pack_directory_to_zip(work_dir, output_path)?;

    Ok(IpaMetadata {
        app_name: info_dict
            .get("CFBundleDisplayName")
            .or_else(|| info_dict.get("CFBundleName"))
            .and_then(|v| v.as_string())
            .unwrap_or("Signed App")
            .to_string(),
        bundle_id: final_bundle_id,
        version: info_dict
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string())
            .unwrap_or("1.0")
            .to_string(),
        build_version: info_dict
            .get("CFBundleVersion")
            .and_then(|v| v.as_string())
            .unwrap_or("1")
            .to_string(),
        executable_name: exec_name,
        minimum_os_version: info_dict
            .get("MinimumOSVersion")
            .and_then(|v| v.as_string())
            .unwrap_or("16.0")
            .to_string(),
    })
}

/// Extracts `.dylib` payloads from a Debian `.deb` package (`ar` archive containing `data.tar.*`).
pub fn extract_dylibs_from_deb(deb_path: &Path, dest_frameworks_dir: &Path) -> Result<Vec<String>> {
    let deb_file = fs::File::open(deb_path)?;
    let mut archive = ar::Archive::new(deb_file);
    let mut extracted = Vec::new();

    while let Some(entry_res) = archive.next_entry() {
        let mut entry = entry_res.map_err(|e| ZeroStoreError::Signing {
            message: format!("Invalid .deb ar archive: {e}"),
        })?;
        let name = String::from_utf8_lossy(entry.header().identifier()).to_string();

        if !name.starts_with("data.tar") {
            continue;
        }

        let mut raw_tar_data = Vec::new();
        entry.read_to_end(&mut raw_tar_data)?;

        let tar_bytes: Vec<u8> = if name.ends_with(".gz") {
            let mut dec = GzDecoder::new(Cursor::new(&raw_tar_data));
            let mut out = Vec::new();
            dec.read_to_end(&mut out)?;
            out
        } else if name.ends_with(".xz") {
            let mut out = Vec::new();
            lzma_rs::xz_decompress(&mut Cursor::new(&raw_tar_data), &mut out).map_err(|e| {
                ZeroStoreError::Signing {
                    message: format!("Failed decompressing data.tar.xz in .deb: {e}"),
                }
            })?;
            out
        } else if name.ends_with(".tar") {
            raw_tar_data
        } else {
            return Err(ZeroStoreError::Signing {
                message: format!("Unsupported .deb payload compression: {name}"),
            });
        };

        let mut tar_archive = tar::Archive::new(Cursor::new(tar_bytes));
        for tar_entry_res in tar_archive.entries()? {
            let mut tar_entry = tar_entry_res?;
            let path = tar_entry.path()?.to_path_buf();
            if path.extension().and_then(|e| e.to_str()) == Some("dylib") {
                if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                    let target = dest_frameworks_dir.join(file_name);
                    let mut out_file = fs::File::create(&target)?;
                    std::io::copy(&mut tar_entry, &mut out_file)?;
                    extracted.push(file_name.to_string());
                }
            }
        }
    }

    if extracted.is_empty() {
        return Err(ZeroStoreError::Signing {
            message: format!("No .dylib files found inside .deb archive: {}", deb_path.display()),
        });
    }
    Ok(extracted)
}

/// Injects an `LC_LOAD_DYLIB` command into a 64-bit Mach-O binary (thin or FAT/Universal).
/// Idempotent if `dylib_install_path` is already present in load commands.
pub fn inject_lc_load_dylib(macho_bytes: &[u8], dylib_install_path: &str) -> Result<Vec<u8>> {
    let mut out = macho_bytes.to_vec();
    let parsed = Mach::parse(&out).map_err(|e| ZeroStoreError::Signing {
        message: format!("Failed parsing Mach-O binary: {e}"),
    })?;

    match parsed {
        Mach::Binary(_) => patch_single_macho_64(&mut out, 0, dylib_install_path)?,
        Mach::Fat(fat) => {
            let arches: Vec<_> = fat.arches().map_err(|e| ZeroStoreError::Signing {
                message: format!("Failed reading FAT Mach-O arches: {e}"),
            })?;
            for arch in arches {
                let start = arch.offset as usize;
                let end = start + arch.size as usize;
                if end > out.len() {
                    return Err(ZeroStoreError::Signing {
                        message: "FAT Mach-O slice out of bounds".to_string(),
                    });
                }
                patch_single_macho_64(&mut out[start..end], 0, dylib_install_path)?;
            }
        }
    }

    Ok(out)
}

fn patch_single_macho_64(slice: &mut [u8], base: usize, dylib_path: &str) -> Result<()> {
    if slice.len() < base + 32 {
        return Err(ZeroStoreError::Signing {
            message: "Mach-O slice too small for 64-bit header".to_string(),
        });
    }

    let magic = u32::from_le_bytes(slice[base..base + 4].try_into().unwrap());
    if magic != MH_MAGIC_64 {
        return Err(ZeroStoreError::Signing {
            message: format!("Expected 64-bit little-endian Mach-O (0xFEEDFACF), got 0x{magic:08x}"),
        });
    }

    let ncmds = u32::from_le_bytes(slice[base + 16..base + 20].try_into().unwrap());
    let sizeofcmds = u32::from_le_bytes(slice[base + 20..base + 24].try_into().unwrap());
    let header_size = 32usize; // sizeof(mach_header_64)
    let cmds_end = base + header_size + sizeofcmds as usize;

    if cmds_end > slice.len() {
        return Err(ZeroStoreError::Signing {
            message: "Mach-O load commands extend past binary length".to_string(),
        });
    }

    // Walk existing commands to check duplicates and locate earliest section offset (padding end)
    let mut cursor = base + header_size;
    let mut min_section_offset = slice.len();
    for _ in 0..ncmds {
        if cursor + 8 > cmds_end {
            break;
        }
        let cmd = u32::from_le_bytes(slice[cursor..cursor + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(slice[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || cursor + cmdsize > cmds_end {
            break;
        }
        if cmd == LC_LOAD_DYLIB || cmd == 0x18 /* LC_LOAD_WEAK_DYLIB */ {
            if cmdsize >= 24 {
                let str_offset =
                    u32::from_le_bytes(slice[cursor + 8..cursor + 12].try_into().unwrap()) as usize;
                if str_offset < cmdsize {
                    let raw_str = &slice[cursor + str_offset..cursor + cmdsize];
                    let name = raw_str.split(|b| *b == 0).next().unwrap_or(&[]);
                    if name == dylib_path.as_bytes() {
                        return Ok(()); // Already injected
                    }
                }
            }
        } else if cmd == 0x19 /* LC_SEGMENT_64 */ && cmdsize >= 72 {
            let nsects =
                u32::from_le_bytes(slice[cursor + 64..cursor + 68].try_into().unwrap()) as usize;
            let mut sect_off = cursor + 72;
            for _ in 0..nsects {
                if sect_off + 80 > cursor + cmdsize {
                    break;
                }
                let file_off =
                    u32::from_le_bytes(slice[sect_off + 48..sect_off + 52].try_into().unwrap())
                        as usize;
                if file_off > 0 && file_off < min_section_offset {
                    min_section_offset = file_off;
                }
                sect_off += 80;
            }
        }
        cursor += cmdsize;
    }

    // Build 8-byte aligned LC_LOAD_DYLIB (24-byte dylib_command + null-terminated path)
    let path_bytes = dylib_path.as_bytes();
    let raw_len = 24 + path_bytes.len() + 1;
    let padded_len = (raw_len + 7) & !7;

    if cmds_end + padded_len > base + min_section_offset {
        return Err(ZeroStoreError::Signing {
            message: format!(
                "Insufficient Mach-O header padding ({} bytes free, need {} bytes) to inject {}",
                (base + min_section_offset).saturating_sub(cmds_end),
                padded_len,
                dylib_path
            ),
        });
    }

    let mut lc = vec![0u8; padded_len];
    lc[0..4].copy_from_slice(&LC_LOAD_DYLIB.to_le_bytes());
    lc[4..8].copy_from_slice(&(padded_len as u32).to_le_bytes());
    lc[8..12].copy_from_slice(&24u32.to_le_bytes()); // dylib.name.offset
    lc[12..16].copy_from_slice(&2u32.to_le_bytes()); // timestamp
    lc[16..20].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // current_version 1.0.0
    lc[20..24].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // compatibility_version 1.0.0
    lc[24..24 + path_bytes.len()].copy_from_slice(path_bytes);

    slice[cmds_end..cmds_end + padded_len].copy_from_slice(&lc);
    slice[base + 16..base + 20].copy_from_slice(&(ncmds + 1).to_le_bytes());
    slice[base + 20..base + 24].copy_from_slice(&(sizeofcmds + padded_len as u32).to_le_bytes());
    Ok(())
}

/// Parses the `<plist>...</plist>` dictionary embedded in a CMS-signed `.mobileprovision`
/// file. Returns `None` when the payload is not an embedded plist.
pub(crate) fn profile_plist_dict(profile_bytes: &[u8]) -> Result<Option<plist::Dictionary>> {
    let text = String::from_utf8_lossy(profile_bytes);
    let Some(start) = text.find("<?xml").or_else(|| text.find("<plist")) else {
        return Ok(None);
    };
    let Some(end_rel) = text[start..].find("</plist>") else {
        return Ok(None);
    };
    let plist_slice = &text[start..start + end_rel + "</plist>".len()];
    let value = plist::Value::from_reader(Cursor::new(plist_slice.as_bytes()))?;
    Ok(value.as_dictionary().cloned())
}

/// Extracts the `<plist>...</plist>` dictionary embedded in a CMS-signed `.mobileprovision`
/// file and serializes its `Entitlements` dictionary as standalone XML plist.
pub fn extract_entitlements_xml_from_profile(profile_bytes: &[u8]) -> Result<Option<String>> {
    let Some(entitlements) = profile_plist_dict(profile_bytes)?
        .and_then(|d| d.get("Entitlements").cloned())
    else {
        return Ok(None);
    };

    let mut xml = Vec::new();
    entitlements.to_writer_xml(&mut xml)?;
    Ok(Some(String::from_utf8_lossy(&xml).into_owned()))
}

/// Decodes the DER bytes of a PEM-encoded X.509 certificate.
fn pem_certificate_der(cert_pem: &str) -> Result<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let body: String = cert_pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----BEGIN ") && !l.starts_with("-----END "))
        .collect();
    B64.decode(body).map_err(|e| ZeroStoreError::Signing {
        message: format!("Invalid signing certificate PEM: {e}"),
    })
}

/// Fails fast when a `.mobileprovision` cannot actually authorize the signing certificate and
/// bundle ID we are about to use. A profile/certificate mismatch (stale cache, revoked cert,
/// wrong team, or a bundle-ID rewrite that was not mirrored in the portal) otherwise surfaces
/// only as an opaque install failure or an immediate launch kill by `amfid`.
fn validate_signing_material(
    profile_bytes: &[u8],
    cert_pem: &str,
    expected_bundle_id: &str,
    expected_team_id: Option<&str>,
) -> Result<()> {
    let Some(dict) = profile_plist_dict(profile_bytes)? else {
        return Err(ZeroStoreError::Signing {
            message: format!(
                "Provisioning profile for '{expected_bundle_id}' has no embedded plist payload"
            ),
        });
    };

    if let Some(expiry) = dict.get("ExpirationDate").and_then(|v| v.as_date()) {
        let expiry_system: std::time::SystemTime = expiry.into();
        let expiry_epoch = expiry_system
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_default();
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_default();
        if expiry_epoch <= now_epoch + 300 {
            return Err(ZeroStoreError::Signing {
                message: format!(
                    "Provisioning profile for '{expected_bundle_id}' expired or expires within 5 minutes (expires_at_epoch={expiry_epoch}, now_epoch={now_epoch}). Refresh the profile or sign in again before installing."
                ),
            });
        }
    }

    let cert_der = pem_certificate_der(cert_pem)?;
    if let Some(certs) = dict.get("DeveloperCertificates").and_then(|v| v.as_array()) {
        let cert_in_profile = certs
            .iter()
            .filter_map(|v| v.as_data())
            .any(|der| der == cert_der.as_slice());
        if !cert_in_profile {
            return Err(ZeroStoreError::Signing {
                message: format!(
                    "Signing certificate is not included in the provisioning profile for '{expected_bundle_id}'. The cached certificate may have been revoked or re-issued; refresh the profile before installing."
                ),
            });
        }
    }

    if let Some(team_id) = expected_team_id.filter(|t| !t.trim().is_empty()) {
        if let Some(profile_team) = dict
            .get("TeamIdentifier")
            .and_then(|v| v.as_array())
            .and_then(|teams| teams.first())
            .and_then(|v| v.as_string())
        {
            if profile_team != team_id {
                return Err(ZeroStoreError::Signing {
                    message: format!(
                        "Provisioning profile for '{expected_bundle_id}' belongs to team '{profile_team}', but signing with team '{team_id}' was requested."
                    ),
                });
            }
        }
    }

    if let Some(entitlements) = dict.get("Entitlements").and_then(|v| v.as_dictionary()) {
        if let Some(app_id) = entitlements
            .get("application-identifier")
            .and_then(|v| v.as_string())
        {
            let bundle_part = app_id.split_once('.').map(|(_, id)| id).unwrap_or(app_id);
            let covers_bundle = bundle_part == "*"
                || bundle_part == expected_bundle_id
                || bundle_part.ends_with(&format!(".{expected_bundle_id}"));
            if !covers_bundle {
                return Err(ZeroStoreError::Signing {
                    message: format!(
                        "Provisioning profile application-identifier '{app_id}' does not cover bundle ID '{expected_bundle_id}'. Register the app ID (or re-run signing after a bundle-ID rewrite) before installing."
                    ),
                });
            }
        }
    }

    Ok(())
}

fn rewrite_nested_bundle_ids_recursive(
    bundle_dir: &Path,
    old_root_id: &str,
    new_root_id: &str,
) -> Result<()> {
    for sub in ["PlugIns", "Extensions", "Watch"] {
        let sub_dir = bundle_dir.join(sub);
        if !sub_dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&sub_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
            if ext != "appex" && ext != "app" {
                continue;
            }

            let plist_path = path.join("Info.plist");
            if plist_path.is_file() {
                if let Ok(plist::Value::Dictionary(mut dict)) = plist::Value::from_file(&plist_path) {
                    if let Some(old_child_id) =
                        dict.get("CFBundleIdentifier").and_then(|v| v.as_string())
                    {
                        let updated = compute_rewritten_child_bundle_id(
                            old_child_id,
                            old_root_id,
                            new_root_id,
                            &path,
                        );
                        dict.insert("CFBundleIdentifier".into(), plist::Value::String(updated));
                    }

                    if dict.contains_key("WKCompanionAppBundleIdentifier") {
                        dict.insert(
                            "WKCompanionAppBundleIdentifier".into(),
                            plist::Value::String(new_root_id.to_string()),
                        );
                    }

                    if let Some(plist::Value::Dictionary(mut ns_ext)) =
                        dict.get("NSExtension").cloned()
                    {
                        if let Some(plist::Value::Dictionary(mut attrs)) =
                            ns_ext.get("NSExtensionAttributes").cloned()
                        {
                            if let Some(old_wk_app) = attrs
                                .get("WKAppBundleIdentifier")
                                .and_then(|v| v.as_string())
                                .map(|s| s.to_string())
                            {
                                let new_wk_app = if let Some(suffix) =
                                    old_wk_app.strip_prefix(old_root_id)
                                {
                                    format!("{new_root_id}{suffix}")
                                } else {
                                    format!("{new_root_id}.watchkitapp")
                                };
                                attrs.insert(
                                    "WKAppBundleIdentifier".into(),
                                    plist::Value::String(new_wk_app),
                                );
                                ns_ext.insert(
                                    "NSExtensionAttributes".into(),
                                    plist::Value::Dictionary(attrs),
                                );
                                dict.insert(
                                    "NSExtension".into(),
                                    plist::Value::Dictionary(ns_ext),
                                );
                            }
                        }
                    }

                    plist::Value::Dictionary(dict).to_file_xml(&plist_path)?;
                }
            }

            rewrite_nested_bundle_ids_recursive(&path, old_root_id, new_root_id)?;
        }
    }
    Ok(())
}

/// Rewrites `BGTaskSchedulerPermittedIdentifiers` entries that are prefixed by the original
/// root bundle ID so they still match the identifier the app registers at launch
/// (`<final_bundle_id>.refresh`) after a Free Personal Team bundle-ID rewrite. Entries for
/// other prefixes are preserved verbatim; if any `*.refresh` entry existed, the final
/// `<final_bundle_id>.refresh` identifier is guaranteed to be present (deduplicated).
fn rewrite_bg_task_identifiers(
    dict: &mut plist::Dictionary,
    old_root_id: &str,
    new_root_id: &str,
) {
    let Some(plist::Value::Array(entries)) = dict
        .get("BGTaskSchedulerPermittedIdentifiers")
        .cloned()
    else {
        return;
    };

    let old_prefix = format!("{old_root_id}.");
    let mut rewritten: Vec<plist::Value> = Vec::with_capacity(entries.len() + 1);
    let mut saw_refresh = false;
    for entry in &entries {
        let Some(identifier) = entry.as_string() else {
            rewritten.push(entry.clone());
            continue;
        };
        if identifier.ends_with(".refresh") {
            saw_refresh = true;
        }
        let updated = match identifier.strip_prefix(&old_prefix) {
            Some(suffix) => format!("{new_root_id}.{suffix}"),
            None if identifier == old_root_id => new_root_id.to_string(),
            None => identifier.to_string(),
        };
        let value = plist::Value::String(updated);
        if !rewritten.contains(&value) {
            rewritten.push(value);
        }
    }
    if saw_refresh {
        let refresh = plist::Value::String(format!("{new_root_id}.refresh"));
        if !rewritten.contains(&refresh) {
            rewritten.push(refresh);
        }
    }

    dict.insert(
        "BGTaskSchedulerPermittedIdentifiers".into(),
        plist::Value::Array(rewritten),
    );
}

fn compute_rewritten_child_bundle_id(
    old_child_id: &str,
    old_root_id: &str,
    new_root_id: &str,
    child_path: &Path,
) -> String {
    if let Some(suffix) = old_child_id.strip_prefix(old_root_id) {
        format!("{new_root_id}{suffix}")
    } else {
        let child_stem: String = child_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("extension")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let safe_stem = if child_stem.is_empty() {
            "extension"
        } else {
            &child_stem
        };
        format!("{new_root_id}.{safe_stem}")
    }
}

fn embed_extension_profiles_recursive(
    root_bundle_dir: &Path,
    current_bundle_dir: &Path,
    extension_profiles: &BTreeMap<String, Vec<u8>>,
    settings: &mut SigningSettings,
    settings_prefix: &str,
) -> Result<()> {
    for sub in ["PlugIns", "Extensions", "Watch"] {
        let sub_dir = current_bundle_dir.join(sub);
        if !sub_dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&sub_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
            if ext != "appex" && ext != "app" {
                continue;
            }

            // `apple-codesign` keys nested signing scopes with native path separators
            // inside each bundle and `/` between bundle levels. Building the scope from
            // the recursion (instead of a `Path` with `/`) keeps extension entitlements
            // applied on Windows too; otherwise the appex is signed without
            // `application-identifier` and iOS rejects it at install/launch.
            let settings_scope = nested_settings_scope(
                settings_prefix,
                sub,
                &entry.file_name().to_string_lossy(),
            );

            if let Ok(rel) = path.strip_prefix(root_bundle_dir) {
                let rel_unix = rel.to_string_lossy().replace('\\', "/");
                let child_id = fs::read(path.join("Info.plist"))
                    .ok()
                    .and_then(|bytes| plist::Value::from_reader(Cursor::new(&bytes)).ok())
                    .and_then(|v| v.into_dictionary())
                    .and_then(|d| {
                        d.get("CFBundleIdentifier")
                            .and_then(|s| s.as_string())
                            .map(str::to_string)
                    });

                let matched_profile = child_id
                    .as_deref()
                    .and_then(|id| extension_profiles.get(id))
                    .or_else(|| extension_profiles.get(&rel_unix))
                    .or_else(|| extension_profiles.get(&rel.to_string_lossy().to_string()));

                if let Some(profile_bytes) = matched_profile {
                    fs::write(path.join("embedded.mobileprovision"), profile_bytes)?;
                    if let Some(child_ent) = extract_entitlements_xml_from_profile(profile_bytes)? {
                        settings
                            .set_entitlements_xml(SettingsScope::Path(settings_scope.clone()), child_ent)
                            .map_err(|e| ZeroStoreError::Signing {
                                message: format!("Failed setting extension entitlements: {e}"),
                            })?;
                    }
                }
            }

            embed_extension_profiles_recursive(
                root_bundle_dir,
                &path,
                extension_profiles,
                settings,
                &settings_scope,
            )?;
        }
    }
    Ok(())
}

/// Builds the nested-signing scope exactly as `apple-bundles`/`apple-codesign`
/// enumerate it: native separators within one bundle, `/` between nested bundles.
fn nested_settings_scope(prefix: &str, directory: &str, name: &str) -> String {
    let leaf = format!("{directory}{}{name}", std::path::MAIN_SEPARATOR);
    if prefix.is_empty() {
        leaf
    } else {
        format!("{prefix}/{leaf}")
    }
}

fn find_main_info_plist_entry(archive: &ZipArchive<fs::File>) -> Result<String> {
    for name in archive.file_names() {
        if name.starts_with("Payload/") && name.ends_with(".app/Info.plist") {
            let slash_count = name.matches('/').count();
            if slash_count == 2 {
                return Ok(name.to_string());
            }
        }
    }
    Err(ZeroStoreError::Signing {
        message: "No Payload/*.app/Info.plist found inside IPA".to_string(),
    })
}

fn find_app_bundle_dir(payload_dir: &Path) -> Result<PathBuf> {
    if !payload_dir.is_dir() {
        return Err(ZeroStoreError::Signing {
            message: "IPA missing Payload directory".to_string(),
        });
    }
    for entry in fs::read_dir(payload_dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() && p.extension().and_then(|e| e.to_str()) == Some("app") {
            return Ok(p);
        }
    }
    Err(ZeroStoreError::Signing {
        message: "No .app bundle found inside Payload/".to_string(),
    })
}

pub(crate) fn extract_zip_safely(zip_path: &Path, dest_dir: &Path) -> Result<()> {
    let file = fs::File::open(zip_path)?;
    let mut archive = ZipArchive::new(file).map_err(|e| ZeroStoreError::Signing {
        message: format!("Failed opening IPA zip: {e}"),
    })?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| ZeroStoreError::Signing {
            message: format!("Zip entry read error: {e}"),
        })?;
        let rel_path = Path::new(entry.name());
        if rel_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            return Err(ZeroStoreError::Signing {
                message: format!("Unsafe zip path traversal entry: {}", entry.name()),
            });
        }
        let out_path = dest_dir.join(rel_path);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = fs::File::create(&out_path)?;
            std::io::copy(&mut entry, &mut out_file)?;
        }
    }
    Ok(())
}

fn is_already_compressed_asset(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp")
        || lower.ends_with(".gif")
        || lower.ends_with(".heic")
        || lower.ends_with(".mp4")
        || lower.ends_with(".mov")
        || lower.ends_with(".m4a")
        || lower.ends_with(".mp3")
        || lower.ends_with(".aac")
        || lower.ends_with(".zip")
        || lower.ends_with(".ipa")
        || lower.ends_with(".car")
}

fn pack_directory_to_zip(src_dir: &Path, out_zip_path: &Path) -> Result<()> {
    let out_file = fs::File::create(out_zip_path)?;
    let out_canonical = fs::canonicalize(out_zip_path).ok();
    let mut writer = ZipWriter::new(out_file);
    // Use fast compression level 1 (`Stored` for already-compressed media) instead of default
    // level 6 deflate, cutting on-device IPA signing/refresh repacking time by 5x–15x while
    // keeping IPA size reasonable for installd transfer over loopback.
    let fast_deflate = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(1));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

    let mut stack = vec![src_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path == out_zip_path
                || (out_canonical.is_some() && fs::canonicalize(&path).ok() == out_canonical)
            {
                continue;
            }
            let rel = path
                .strip_prefix(src_dir)
                .map_err(|e| ZeroStoreError::Signing {
                    message: e.to_string(),
                })?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");

            if path.is_dir() {
                let dir_name = format!("{rel_str}/");
                writer
                    .add_directory(dir_name, stored)
                    .map_err(|e| ZeroStoreError::Signing {
                        message: e.to_string(),
                    })?;
                stack.push(path);
            } else {
                let file_options = if is_already_compressed_asset(&rel_str) {
                    stored
                } else {
                    fast_deflate
                };
                writer
                    .start_file(rel_str, file_options)
                    .map_err(|e| ZeroStoreError::Signing {
                        message: e.to_string(),
                    })?;
                let mut f = fs::File::open(&path)?;
                std::io::copy(&mut f, &mut writer)?;
            }
        }
    }

    writer.finish().map_err(|e| ZeroStoreError::Signing {
        message: e.to_string(),
    })?;
    Ok(())
}

pub(crate) fn tempfile_work_dir() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("zerostore_sign_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn minimal_arm64_macho_with_padding() -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        // mach_header_64 (32 bytes)
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
        buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        buf[20..24].copy_from_slice(&152u32.to_le_bytes()); // sizeofcmds = 72 + 80

        // LC_SEGMENT_64 (72 bytes) + 1 section (80 bytes) at offset 32..184
        let seg = 32;
        buf[seg..seg + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
        buf[seg + 4..seg + 8].copy_from_slice(&152u32.to_le_bytes()); // cmdsize
        buf[seg + 8..seg + 14].copy_from_slice(b"__TEXT");
        buf[seg + 40..seg + 48].copy_from_slice(&4096u64.to_le_bytes()); // filesize
        buf[seg + 64..seg + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1

        let sect = seg + 72;
        buf[sect..sect + 6].copy_from_slice(b"__text");
        buf[sect + 48..sect + 52].copy_from_slice(&2048u32.to_le_bytes()); // section file offset
        buf
    }

    #[test]
    fn injects_lc_load_dylib_idempotently() {
        let macho = minimal_arm64_macho_with_padding();
        let dylib = "@executable_path/Frameworks/ZeroTweak.dylib";

        let patched = inject_lc_load_dylib(&macho, dylib).unwrap();
        let ncmds = u32::from_le_bytes(patched[16..20].try_into().unwrap());
        assert_eq!(ncmds, 2);

        // Injecting the same dylib twice is a no-op
        let patched_twice = inject_lc_load_dylib(&patched, dylib).unwrap();
        let ncmds_twice = u32::from_le_bytes(patched_twice[16..20].try_into().unwrap());
        assert_eq!(ncmds_twice, 2);
    }

    #[test]
    fn extracts_entitlements_from_cms_wrapped_mobileprovision() {
        let fake_cms = b"\x30\x82\x01\x00SOME_CMS_HEADER<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\"><dict>
<key>Name</key><string>iOS Team Provisioning Profile</string>
<key>Entitlements</key><dict>
<key>application-identifier</key><string>ABC123.dev.zerostore.test</string>
</dict></dict></plist>\x00\x01CMS_SIG";

        let xml = extract_entitlements_xml_from_profile(fake_cms)
            .unwrap()
            .unwrap();
        assert!(xml.contains("application-identifier"));
        assert!(xml.contains("ABC123.dev.zerostore.test"));
    }

    #[test]
    fn extracts_dylib_from_deb_ar_tar_gz() {
        let tmp = tempfile::tempdir().unwrap();
        let deb_path = tmp.path().join("tweak.deb");
        let out_fw = tmp.path().join("Frameworks");
        fs::create_dir_all(&out_fw).unwrap();

        // Build tar.gz payload in memory
        let mut tar_buf = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_buf);
            let payload = b"FAKE_DYLIB_MACHO";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tb.append_data(
                &mut header,
                "Library/MobileSubstrate/DynamicLibraries/MyTweak.dylib",
                &payload[..],
            )
            .unwrap();
            tb.finish().unwrap();
        }

        let mut gz_buf = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz_buf, flate2::Compression::default());
            enc.write_all(&tar_buf).unwrap();
            enc.finish().unwrap();
        }

        {
            let deb_file = fs::File::create(&deb_path).unwrap();
            let mut ar_builder = ar::Builder::new(deb_file);
            let header = ar::Header::new(b"data.tar.gz".to_vec(), gz_buf.len() as u64);
            ar_builder.append(&header, &gz_buf[..]).unwrap();
        }

        let extracted = extract_dylibs_from_deb(&deb_path, &out_fw).unwrap();
        assert_eq!(extracted, vec!["MyTweak.dylib"]);
        assert_eq!(
            fs::read(out_fw.join("MyTweak.dylib")).unwrap(),
            b"FAKE_DYLIB_MACHO"
        );
    }

    #[test]
    fn rewrites_nested_appex_and_watch_bundle_ids_recursively() {
        let tmp = tempfile::tempdir().unwrap();
        let app_dir = tmp.path().join("Example.app");
        let ext_dir = app_dir.join("PlugIns").join("Widget.appex");
        let watch_app_dir = app_dir.join("Watch").join("WatchApp.app");
        let watch_ext_dir = watch_app_dir.join("PlugIns").join("WatchExtension.appex");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::create_dir_all(&watch_ext_dir).unwrap();

        let mut ext_plist = plist::Dictionary::new();
        ext_plist.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.orig.app.widget".into()),
        );
        plist::Value::Dictionary(ext_plist)
            .to_file_xml(ext_dir.join("Info.plist"))
            .unwrap();

        let mut watch_plist = plist::Dictionary::new();
        watch_plist.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.orig.app.watchkitapp".into()),
        );
        watch_plist.insert(
            "WKCompanionAppBundleIdentifier".into(),
            plist::Value::String("com.orig.app".into()),
        );
        plist::Value::Dictionary(watch_plist)
            .to_file_xml(watch_app_dir.join("Info.plist"))
            .unwrap();

        let mut watch_ext_attrs = plist::Dictionary::new();
        watch_ext_attrs.insert(
            "WKAppBundleIdentifier".into(),
            plist::Value::String("com.orig.app.watchkitapp".into()),
        );
        let mut watch_ns_ext = plist::Dictionary::new();
        watch_ns_ext.insert(
            "NSExtensionAttributes".into(),
            plist::Value::Dictionary(watch_ext_attrs),
        );
        let mut watch_ext_plist = plist::Dictionary::new();
        watch_ext_plist.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.orig.app.watchkitapp.watchkitextension".into()),
        );
        watch_ext_plist.insert(
            "WKCompanionAppBundleIdentifier".into(),
            plist::Value::String("com.orig.app".into()),
        );
        watch_ext_plist.insert("NSExtension".into(), plist::Value::Dictionary(watch_ns_ext));
        plist::Value::Dictionary(watch_ext_plist)
            .to_file_xml(watch_ext_dir.join("Info.plist"))
            .unwrap();

        rewrite_nested_bundle_ids_recursive(&app_dir, "com.orig.app", "dev.zerostore.custom")
            .unwrap();

        let ext_after = plist::Value::from_file(ext_dir.join("Info.plist"))
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(
            ext_after.get("CFBundleIdentifier").and_then(|v| v.as_string()),
            Some("dev.zerostore.custom.widget")
        );

        let watch_after = plist::Value::from_file(watch_app_dir.join("Info.plist"))
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(
            watch_after.get("CFBundleIdentifier").and_then(|v| v.as_string()),
            Some("dev.zerostore.custom.watchkitapp")
        );
        assert_eq!(
            watch_after
                .get("WKCompanionAppBundleIdentifier")
                .and_then(|v| v.as_string()),
            Some("dev.zerostore.custom")
        );

        let watch_ext_after = plist::Value::from_file(watch_ext_dir.join("Info.plist"))
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(
            watch_ext_after
                .get("CFBundleIdentifier")
                .and_then(|v| v.as_string()),
            Some("dev.zerostore.custom.watchkitapp.watchkitextension")
        );
        let wk_app = watch_ext_after
            .get("NSExtension")
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("NSExtensionAttributes"))
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("WKAppBundleIdentifier"))
            .and_then(|v| v.as_string());
        assert_eq!(wk_app, Some("dev.zerostore.custom.watchkitapp"));
    }

    #[test]
    fn inspects_nested_extensions_and_rewrites_ids() {
        let tmp = tempfile_work_dir().unwrap();
        let app_dir = tmp.join("Payload").join("ZeroStore.app");
        let ext_dir = app_dir.join("PlugIns").join("TunnelExtension.appex");
        fs::create_dir_all(&ext_dir).unwrap();

        let mut root_plist = plist::Dictionary::new();
        root_plist.insert("CFBundleIdentifier".into(), plist::Value::String("dev.zerostore.app".into()));
        root_plist.insert("CFBundleExecutable".into(), plist::Value::String("ZeroStore".into()));
        root_plist.insert("CFBundleName".into(), plist::Value::String("ZeroStore".into()));
        plist::Value::Dictionary(root_plist)
            .to_file_xml(app_dir.join("Info.plist"))
            .unwrap();

        let mut ext_plist = plist::Dictionary::new();
        ext_plist.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("dev.zerostore.app.TunnelExtension".into()),
        );
        ext_plist.insert(
            "CFBundleDisplayName".into(),
            plist::Value::String("ZeroStore Loopback Tunnel".into()),
        );
        plist::Value::Dictionary(ext_plist)
            .to_file_xml(ext_dir.join("Info.plist"))
            .unwrap();

        let ipa_path = tmp.join("ZeroStore.ipa");
        pack_directory_to_zip(&tmp, &ipa_path).unwrap();

        let exts_orig = inspect_ipa_extensions(&ipa_path, None).unwrap();
        assert_eq!(exts_orig.len(), 1);
        assert_eq!(exts_orig[0].relative_path, "PlugIns/TunnelExtension.appex");
        assert_eq!(exts_orig[0].bundle_id, "dev.zerostore.app.TunnelExtension");

        let exts_rewritten =
            inspect_ipa_extensions(&ipa_path, Some("dev.zerostore.app.m867dgwaj8")).unwrap();
        assert_eq!(exts_rewritten.len(), 1);
        assert_eq!(
            exts_rewritten[0].bundle_id,
            "dev.zerostore.app.m867dgwaj8.TunnelExtension"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    fn test_certificate() -> (String, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::default();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), cert.der().to_vec())
    }

    fn fake_profile(
        app_id: &str,
        team_id: &str,
        cert_der: &[u8],
        expires_in_secs: i64,
    ) -> Vec<u8> {
        let mut entitlements = plist::Dictionary::new();
        entitlements.insert(
            "application-identifier".into(),
            plist::Value::String(app_id.into()),
        );
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "Entitlements".into(),
            plist::Value::Dictionary(entitlements),
        );
        dict.insert(
            "TeamIdentifier".into(),
            plist::Value::Array(vec![plist::Value::String(team_id.into())]),
        );
        dict.insert(
            "DeveloperCertificates".into(),
            plist::Value::Array(vec![plist::Value::Data(cert_der.to_vec())]),
        );
        let now = std::time::SystemTime::now();
        let expiry = if expires_in_secs >= 0 {
            now + std::time::Duration::from_secs(expires_in_secs as u64)
        } else {
            now - std::time::Duration::from_secs(expires_in_secs.unsigned_abs())
        };
        dict.insert("ExpirationDate".into(), plist::Value::Date(expiry.into()));

        let mut bytes = Vec::new();
        plist::Value::Dictionary(dict)
            .to_writer_xml(&mut bytes)
            .unwrap();
        bytes
    }

    #[test]
    fn validates_profile_certificate_team_and_bundle_before_signing() {
        let (cert_pem, cert_der) = test_certificate();
        let valid = fake_profile(
            "TEAM123.dev.zerostore.app",
            "TEAM123",
            &cert_der,
            7 * 86_400,
        );
        assert!(validate_signing_material(
            &valid,
            &cert_pem,
            "dev.zerostore.app",
            Some("TEAM123")
        )
        .is_ok());

        // Wildcard app IDs still cover the rewritten bundle ID.
        let wildcard = fake_profile("TEAM123.*", "TEAM123", &cert_der, 7 * 86_400);
        assert!(validate_signing_material(
            &wildcard,
            &cert_pem,
            "dev.zerostore.app",
            Some("TEAM123")
        )
        .is_ok());

        let expired = fake_profile("TEAM123.dev.zerostore.app", "TEAM123", &cert_der, -60);
        let err = validate_signing_material(
            &expired,
            &cert_pem,
            "dev.zerostore.app",
            Some("TEAM123"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("expired"), "unexpected error: {err}");

        // Profile issued for the pre-rewrite bundle ID cannot sign the rewritten app.
        let err = validate_signing_material(
            &valid,
            &cert_pem,
            "dev.zerostore.app.TEAM123",
            Some("TEAM123"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("does not cover"), "unexpected error: {err}");

        let err = validate_signing_material(
            &valid,
            &cert_pem,
            "dev.zerostore.app",
            Some("OTHERTEAM"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("belongs to team"), "unexpected error: {err}");

        // A re-issued certificate is no longer present in the cached profile.
        let (other_cert_pem, _) = test_certificate();
        let err = validate_signing_material(
            &valid,
            &other_cert_pem,
            "dev.zerostore.app",
            Some("TEAM123"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("not included"), "unexpected error: {err}");
    }

    #[test]
    fn rewrites_bg_task_identifiers_on_bundle_id_rewrite() {
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "BGTaskSchedulerPermittedIdentifiers".into(),
            plist::Value::Array(vec![
                plist::Value::String("dev.zerostore.app.refresh".into()),
                plist::Value::String("dev.zerostore.app.processing".into()),
                plist::Value::String("com.example.other.refresh".into()),
            ]),
        );

        rewrite_bg_task_identifiers(
            &mut dict,
            "dev.zerostore.app",
            "dev.zerostore.app.m867dgwaj8",
        );

        let entries = dict
            .get("BGTaskSchedulerPermittedIdentifiers")
            .and_then(|v| v.as_array())
            .unwrap()
            .iter()
            .map(|v| v.as_string().unwrap_or_default().to_string())
            .collect::<Vec<_>>();
        assert_eq!(
            entries,
            vec![
                "dev.zerostore.app.m867dgwaj8.refresh",
                "dev.zerostore.app.m867dgwaj8.processing",
                "com.example.other.refresh",
            ]
        );

        // No refresh entry originally -> none is invented.
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "BGTaskSchedulerPermittedIdentifiers".into(),
            plist::Value::Array(vec![plist::Value::String("dev.zerostore.app.processing".into())]),
        );
        rewrite_bg_task_identifiers(&mut dict, "dev.zerostore.app", "dev.zerostore.app.team1");
        let entries = dict
            .get("BGTaskSchedulerPermittedIdentifiers")
            .and_then(|v| v.as_array())
            .unwrap()
            .iter()
            .map(|v| v.as_string().unwrap_or_default().to_string())
            .collect::<Vec<_>>();
        assert_eq!(entries, vec!["dev.zerostore.app.team1.processing"]);

        // Missing key -> untouched (no panic).
        let mut dict = plist::Dictionary::new();
        rewrite_bg_task_identifiers(&mut dict, "dev.zerostore.app", "dev.zerostore.app.team1");
        assert!(!dict.contains_key("BGTaskSchedulerPermittedIdentifiers"));
    }

    #[test]
    fn nested_settings_scope_matches_apple_codesign_layout() {
        let sep = std::path::MAIN_SEPARATOR;
        assert_eq!(
            nested_settings_scope("", "PlugIns", "TunnelExtension.appex"),
            format!("PlugIns{sep}TunnelExtension.appex")
        );

        let watch_app = format!("PlugIns{sep}Watch{sep}WatchApp.app");
        assert_eq!(
            nested_settings_scope(&watch_app, "PlugIns", "WatchExtension.appex"),
            format!("{watch_app}/PlugIns{sep}WatchExtension.appex")
        );
    }
}
