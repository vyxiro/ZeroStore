use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use zerostore_core::auth::grandslam::AuthStatus;
use zerostore_core::auth::keychain::KeychainStore;
use zerostore_core::error::ZeroStoreError;
use zerostore_core::ZeroStoreEngine;

struct FileKeychainStore {
    root: PathBuf,
}

impl FileKeychainStore {
    fn new(root: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn key_path(&self, key: &str) -> PathBuf {
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        self.root.join(format!("{digest}.bin"))
    }
}

impl KeychainStore for FileKeychainStore {
    fn get_bytes(&self, key: String) -> std::result::Result<Option<Vec<u8>>, ZeroStoreError> {
        let p = self.key_path(&key);
        if !p.exists() {
            return Ok(None);
        }
        fs::read(p)
            .map(Some)
            .map_err(|e| ZeroStoreError::Keychain {
                message: e.to_string(),
            })
    }

    fn set_bytes(&self, key: String, value: Vec<u8>) -> std::result::Result<(), ZeroStoreError> {
        let p = self.key_path(&key);
        fs::write(p, value).map_err(|e| ZeroStoreError::Keychain {
            message: e.to_string(),
        })
    }

    fn delete_key(&self, key: String) -> std::result::Result<(), ZeroStoreError> {
        let p = self.key_path(&key);
        if p.exists() {
            fs::remove_file(p).map_err(|e| ZeroStoreError::Keychain {
                message: e.to_string(),
            })?;
        }
        Ok(())
    }
}

fn default_persist_dir() -> PathBuf {
    env::var_os("LOCALAPPDATA")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir)
        .join("ZeroStoreCLI")
}

fn prompt_line(label: &str) -> io::Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn parse_flags(args: &[String]) -> (Vec<String>, BTreeMap<String, String>) {
    let mut positional = Vec::new();
    let mut flags = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(name) = arg.strip_prefix("--") {
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                flags.insert(name.to_string(), args[i + 1].clone());
                i += 2;
                continue;
            }
            flags.insert(name.to_string(), "true".to_string());
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }
    (positional, flags)
}

fn print_usage() {
    println!(
        "ZeroStore Windows/Host Smoke-Test CLI\n\
         \n\
         USAGE:\n\
         \tzerostore-cli <COMMAND> [OPTIONS]\n\
         \n\
         COMMANDS:\n\
         \tconfig                            Fetch & display remote client-config.json\n\
         \thealth                            Check all Anisette V3 nodes (Windows-ADI priority)\n\
         \tlogin --apple-id <EMAIL>          Live GrandSlam SRP-6a + 2FA smoke test\n\
         \tteams --apple-id <EMAIL>          List Apple Developer teams with cached GS token\n\
         \trepair --apple-id <EMAIL>         Run repair_session() preserving adi.pb & certs\n\
         \tinspect-ipa <PATH>                Inspect .ipa Info.plist metadata\n\
         \tinspect-pairing <PATH>            Validate .mobiledevicepairing or .rppairing file\n\
         \timport-p12 --apple-id <EMAIL> --p12 <PATH>\n\
         \t                                  Adopt an existing development cert + key\n\
         \t                                  (clears CertOwnedElsewhere without revoking)\n\
         \tdebug-p12 --p12 <PATH>            Dump PKCS#12 TLV tree for diagnostics\n\
         \n\
         OPTIONS:\n\
         \t--config-url <URL>                Custom client-config.json URL\n\
         \t--password <PASSWORD>             Apple ID password / .p12 password\n\
         \t--team <TEAMID>                   Override team ID for import-p12\n\
         \t--persist-dir <DIR>               Directory for local adi.pb/token cache\n\
         \t--sms                             Force SMS 2FA challenge during login"
    );
}

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() || raw_args[0] == "--help" || raw_args[0] == "-h" {
        print_usage();
        return;
    }

    let command = raw_args[0].as_str();
    let (positional, flags) = parse_flags(&raw_args[1..]);

    let persist_dir = flags
        .get("persist-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_persist_dir);
    let config_url = flags.get("config-url").cloned();

    let keychain = Box::new(
        FileKeychainStore::new(persist_dir.clone()).expect("failed creating persist dir"),
    );
    let engine = ZeroStoreEngine::new(keychain, config_url).expect("failed initializing engine");

    match command {
        "debug-p12" => {
            // Dump the PKCS#12 TLV tree with OIDs — diagnoses unsupported
            // ciphers/structures without exposing any key material.
            let Some(p12_path) = flags.get("p12").map(PathBuf::from) else {
                eprintln!("Usage: zerostore-cli debug-p12 --p12 <PATH>");
                std::process::exit(1);
            };
            let bytes = match fs::read(&p12_path) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("Failed reading {}: {err}", p12_path.display());
                    std::process::exit(1);
                }
            };
            fn dump(buf: &[u8], depth: usize) {
                let mut off = 0usize;
                while off < buf.len() {
                    let tag = buf[off];
                    let mut q = off + 1;
                    if q >= buf.len() {
                        break;
                    }
                    let lb = buf[q];
                    q += 1;
                    let len = if lb & 0x80 == 0 {
                        lb as usize
                    } else {
                        let n = (lb & 0x7f) as usize;
                        if n == 0 || n > 4 || buf.len() < q + n {
                            break;
                        }
                        let mut l = 0usize;
                        for b in &buf[q..q + n] {
                            l = (l << 8) | *b as usize;
                        }
                        q += n;
                        l
                    };
                    if q + len > buf.len() {
                        println!("{}tag {:#04x} len {len} TRUNCATED", "  ".repeat(depth), tag);
                        break;
                    }
                    let content = &buf[q..q + len];
                    if tag == 0x06 {
                        println!("{}OID {}", "  ".repeat(depth), zerostore_core::developer::p12_pbes2::debug_oid(content));
                    } else {
                        println!("{}tag {:#04x} len {len}", "  ".repeat(depth), tag);
                        // Recurse into constructed nodes and into OCTET STRINGs
                        // that carry embedded DER (AuthenticatedSafe etc.).
                        let embedded_der = tag == 0x04 && len > 8 && content[0] == 0x30;
                        if (tag & 0x20 != 0 || embedded_der) && depth < 10 {
                            dump(content, depth + 1);
                        }
                    }
                    off = q + len;
                }
            }
            dump(&bytes, 0);
        }
        "import-p12" => {
            let Some(apple_id) = flags.get("apple-id").cloned() else {
                eprintln!("Usage: zerostore-cli import-p12 --apple-id <EMAIL> --p12 <PATH> [--password <PW>] [--team <ID>]");
                std::process::exit(1);
            };
            let Some(p12_path) = flags.get("p12").map(PathBuf::from) else {
                eprintln!("Missing --p12 <PATH>");
                std::process::exit(1);
            };
            let p12_bytes = match fs::read(&p12_path) {
                Ok(bytes) => bytes,
                Err(err) => {
                    eprintln!("Failed reading {}: {err}", p12_path.display());
                    std::process::exit(1);
                }
            };
            let password = flags.get("password").cloned().unwrap_or_default();
            let team_id = flags.get("team").cloned();

            match engine.import_signing_p12(apple_id.clone(), p12_bytes, password, team_id) {
                Ok(summary) => {
                    println!("SUCCESS: adopted existing development certificate");
                    println!("  apple_id:    {apple_id}");
                    println!("  serial:      {}", summary.serial);
                    println!("  team_id:     {}", summary.team_id);
                    println!("  expires:     {} (epoch {})", chrono::DateTime::from_timestamp(summary.expiry_epoch, 0).map(|d| d.to_rfc3339()).unwrap_or_default(), summary.expiry_epoch);
                    println!("Next refresh will reuse this cert instead of reaching the rotation guard.");
                }
                Err(err) => {
                    eprintln!("Import failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        "config" => match engine.refresh_remote_config().await {
            Ok(json_str) => {
                println!("Cache dir: {}", persist_dir.display());
                println!("{json_str}");
            }
            Err(err) => {
                eprintln!("Error refreshing config: {err}");
                std::process::exit(1);
            }
        },
        "health" => {
            let _ = engine.refresh_remote_config().await;
            let statuses = engine.check_anisette_nodes_health().await;
            println!("Anisette V3 Cluster Health (Windows ADI prioritized):");
            for node in statuses {
                let state = if node.healthy { "HEALTHY" } else { "UNHEALTHY" };
                let latency = node
                    .last_latency_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "  [{state}] {} ({}) -> {} | latency={latency} failures={}",
                    node.id, node.platform, node.url, node.consecutive_failures
                );
                if let Some(err) = node.last_error {
                    println!("      last_error: {err}");
                }
            }
        }
        "login" => {
            let apple_id = flags
                .get("apple-id")
                .cloned()
                .unwrap_or_else(|| prompt_line("Apple ID: ").expect("stdin read failed"));
            let password = flags
                .get("password")
                .cloned()
                .unwrap_or_else(|| prompt_line("Password: ").expect("stdin read failed"));

            println!("Authenticating {apple_id} via Windows-first ADI cluster...");
            match engine.sign_in(apple_id.clone(), password).await {
                Ok(res) => match res.status {
                    AuthStatus::Authenticated => {
                        println!(
                            "SUCCESS: Authenticated via node '{}', ADSID={:?}, apps={:?}",
                            res.active_anisette_node, res.adsid, res.available_apps
                        );
                    }
                    AuthStatus::TwoFactorRequired => {
                        println!(
                            "2FA required ({:?}) via node '{}'.",
                            res.two_factor_method, res.active_anisette_node
                        );
                        let use_sms = flags.contains_key("sms");
                        if use_sms {
                            if let Err(err) = engine.request_sms_two_factor().await {
                                eprintln!("Failed requesting SMS code: {err}");
                                std::process::exit(1);
                            }
                            println!("SMS code requested.");
                        }
                        let code = prompt_line("Enter 6-digit 2FA code: ")
                            .expect("failed reading 2FA code");
                        match engine.submit_two_factor_code(code, use_sms).await {
                            Ok(final_res) => {
                                println!(
                                    "2FA VERIFIED: Authenticated via '{}', apps={:?}",
                                    final_res.active_anisette_node, final_res.available_apps
                                );
                            }
                            Err(err) => {
                                eprintln!("2FA verification failed: {err}");
                                std::process::exit(1);
                            }
                        }
                    }
                },
                Err(err) => {
                    eprintln!("Login failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        "teams" => {
            let apple_id = flags
                .get("apple-id")
                .cloned()
                .unwrap_or_else(|| prompt_line("Apple ID: ").expect("stdin read failed"));
            match engine.list_teams(apple_id).await {
                Ok(teams) => println!("{teams:#?}"),
                Err(err) => {
                    eprintln!("listTeams failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        "lookup" => {
            let client = zerostore_core::auth::anisette::build_apple_http_client(15)
                .expect("http client");
            let resp = client
                .get("https://gsa.apple.com/grandslam/GsService2/lookup")
                .header("Accept", "text/x-xml-plist")
                .header("Content-Type", "text/x-xml-plist")
                .header("User-Agent", "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0")
                .header("X-Mme-Client-Info", "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
                .header("X-Xcode-Version", "27.0 (27A5218g)")
                .header("X-Apple-App-Info", "com.apple.gs.xcode.auth")
                .header("Connection", "close")
                .send()
                .await
                .expect("lookup request failed");
            println!("status={}", resp.status());
            println!("{}", resp.text().await.unwrap_or_default());
        }
        "repair" => {
            let apple_id = flags
                .get("apple-id")
                .cloned()
                .unwrap_or_else(|| prompt_line("Apple ID: ").expect("stdin read failed"));
            match engine.repair_session(apple_id) {
                Ok(adi_ok) => {
                    println!("Session repaired (stale tokens cleared, adi.pb preserved={adi_ok}).");
                }
                Err(err) => {
                    eprintln!("Repair failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        "inspect-ipa" => {
            let Some(path) = positional.first() else {
                eprintln!("Usage: zerostore-cli inspect-ipa <path.ipa>");
                std::process::exit(2);
            };
            match engine.inspect_ipa(path.clone()) {
                Ok(meta) => println!("{meta:#?}"),
                Err(err) => {
                    eprintln!("Inspect IPA failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        "inspect-pairing" => {
            let Some(path) = positional.first() else {
                eprintln!("Usage: zerostore-cli inspect-pairing <path.mobiledevicepairing|.rppairing>");
                std::process::exit(2);
            };
            let bytes = fs::read(Path::new(path)).expect("failed reading pairing file");
            match engine.inspect_pairing_file(bytes) {
                Ok(summary) => println!("{summary:#?}"),
                Err(err) => {
                    eprintln!("Inspect pairing failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!("Unknown command: {other}");
            print_usage();
            std::process::exit(2);
        }
    }
}
