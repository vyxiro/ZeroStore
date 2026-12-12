# ZeroStore

**ZeroStore** is a 100% free, open-source iOS on-device sideloader built with a deterministic Rust core (`core-rust`) and a native Swift 6 / SwiftUI app (`ios-app`), engineered to permanently eliminate the Apple GrandSlam login lottery (`-80045`, `502`, `503` errors).

## Key Features

- **Zero-Lottery Deterministic Auth (`core-rust/src/auth/`)**
  - **Dynamic Remote Client Config**: Fetches [config/client-config.json](config/client-config.json) on launch with `ETag` caching + offline fallback. Remote and user-supplied headers are **never overwritten** by hardcoded defaults during `fetch_client_info()` or login retries, with per-endpoint mappings (`GsService2` vs `loginDelegates` vs `developerPortal`).
  - **Windows-First ADI Provisioning & Smart Failover**: Defaults to `<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.akd/1.0)>` and automatically fails over across prioritized Anisette V3 nodes (with exponential backoff + jitter) upon `502`, `503`, `504`, or `-80045`.
  - **Per-User Keychain Isolation**: Isolates `adi.pb`, `device_id`, `X-Apple-I-MD-M`, and 365-day development certificate + private key per Apple ID inside the iOS Keychain (`kSecAttrAccessibleAfterFirstUnlock`). Routine 7-day refreshes renew only `.mobileprovision` profiles.
  - **One-Tap `repair_session()`**: Purges stale GS tokens while preserving `adi.pb` and cached 365-day certificates.
- **PC & Non-PC Universal Compatibility**
  - **PC Loaders**: Compatible with **iLoader**, **Impactor (PlumeImpactor)**, and **Sideloadly**, with `UIFileSharingEnabled` auto-scanning `Documents/` for `.mobiledevicepairing` / `.rppairing` files plus Files / Share Sheet import.
  - **Non-PC On-Device Loopback & iOS 27+ Pairing**: Defaults to **External VPN** (LocalDevVPN / StosVPN on `10.7.0.1`, no Network Extension entitlement needed) with the bundled `TunnelExtension` (`NEPacketTunnelProvider`) as an opt-in for paid Apple IDs, plus an iOS 27+ 6-digit wireless debugging pairing wizard (`RemotePairingClient`). `ZEROSTORE_INCLUDE_TUNNEL=0 bash ios-app/generate-project.sh` strips the extension so free-ID builds ship with one App ID.
- **On-Device IPA Signing, Tweak Injection & Auto-Refresh**
  - Bundle ID & display name customization, `.dylib` and `.deb` (`ar` + `data.tar.gz`/`xz`) extraction, Mach-O `LC_LOAD_DYLIB` patching, and `apple-codesign` bundle signing.
  - `BGAppRefreshTask` + Apple Shortcuts `RefreshAllAppsIntent` for silent daily charger-connected refreshes.

## Repository Layout

```text
ZeroStore/
├── core-rust/                  # Rust core compiled to ZeroStoreCore.xcframework
├── ios-app/                    # Swift 6 / SwiftUI app + TunnelExtension
├── config/
│   ├── client-config.json      # Dynamic remote Apple client-info & failover config
│   └── source.json             # AltStore / iLoader compatible repo manifest
├── scripts/
│   └── generate_source.py      # Generates/updates source.json from a built .ipa
└── .github/workflows/
    └── build-ipa.yml           # Free GitHub Actions CI -> unsigned ZeroStore.ipa
```


## Windows Smoke-Test CLI (`zerostore-cli`)

Test live Anisette Windows-ADI failover, remote config fetching, and Apple GrandSlam login directly from Windows PowerShell:

```powershell
cd core-rust
cargo run --bin zerostore-cli -- config
cargo run --bin zerostore-cli -- health
cargo run --bin zerostore-cli -- login --apple-id you@example.com
cargo run --bin zerostore-cli -- repair --apple-id you@example.com
```

## Cloud macOS Build & GitHub Pages Hosting

Push to `main` (or tag `v1.0.0`) to trigger [.github/workflows/build-ipa.yml](.github/workflows/build-ipa.yml):
- Builds `libzerostore_core.a` (`aarch64-apple-ios`), generates Swift UniFFI bindings, packages `ZeroStoreCore.xcframework`, builds the unsigned `ZeroStore.ipa`, and uploads it as an artifact (plus attaches it to a GitHub Release on `v*` tags).
- Deploys `client-config.json`, `source.json`, and `ZeroStore.ipa` to **GitHub Pages** (`Settings -> Pages -> Source: GitHub Actions`).
