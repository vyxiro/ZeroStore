<div align="center">

![ZeroStore Banner](docs/banner.png)

<p>
  <a href="https://github.com/vyxiro/ZeroStore/releases/latest"><img src="https://img.shields.io/github/v/release/vyxiro/ZeroStore?style=flat-square&color=0A84FF&label=Release" alt="Latest Release" /></a>
  <a href="https://github.com/vyxiro/ZeroStore/actions/workflows/build-ipa.yml"><img src="https://img.shields.io/github/actions/workflow/status/vyxiro/ZeroStore/build-ipa.yml?branch=main&style=flat-square&label=iOS%20IPA" alt="iOS Build Status" /></a>
  <a href="https://github.com/vyxiro/ZeroStore/actions/workflows/build-desktop.yml"><img src="https://img.shields.io/github/actions/workflow/status/vyxiro/ZeroStore/build-desktop.yml?branch=main&style=flat-square&label=ZeroLoader" alt="ZeroLoader Build Status" /></a>
  <img src="https://img.shields.io/badge/Platform-iOS%2016%2B%20%7C%20Windows%20%7C%20macOS%20%7C%20Linux-18181B?style=flat-square" alt="Platforms" />
</p>

**Open-source on-device iOS sideloader (`ZeroStore`) + cross-platform desktop companion (`ZeroLoader`).**  
Built with a deterministic Rust core (`core-rust`), native SwiftUI (`ios-app`), and Tauri v2 (`desktop-loader`).

[Download Latest Release](https://github.com/vyxiro/ZeroStore/releases/latest) · [Install Guide](docs/INSTALL.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Security & Privacy](docs/SECURITY.md)

</div>

---

## Screenshots

<p align="center">
  <img src="docs/screenshots/my-apps.jpg" width="270" alt="ZeroStore My Apps & 7-Day Refresh" />
  &nbsp;&nbsp;&nbsp;&nbsp;
  <img src="docs/screenshots/store.jpg" width="270" alt="ZeroStore App Store Repos" />
</p>

> *Tip: Update screenshots anytime — never include Apple ID emails, Team IDs, or certificate serials.*

---

## Highlights

- **Deterministic Apple Auth (`core-rust/src/auth/`)**
  - **Dynamic Remote Client Config (`schemaVersion: 8`):** Fetches [config/client-config.json](config/client-config.json) with ETag caching and downgrade protection.
  - **Automatic `-29004` Identity Rotation:** Automatically rotates `adi.pb` + `Device ID` across up to **4 fresh identities** and healthy Anisette V3 nodes (`ani.iloader.app`, `ani3.stikstore.app`, `ani.stikstore.app`, `ani.jkcoxson.com`, `mac-ani.jkcoxson.com`, etc.) with **no lockout cooldown** on `-29004`.
  - **Explicit `Reset Anisette` & `Show/Hide Password`:** One-click fresh Device ID without losing your cached 365-day certificate.
  - **Silent `Portal(1100)` Renewal:** Attempts passwordless `o="apptokens"` renewal automatically before asking to re-login.
  - **Session Lock & Per-User Keychain Isolation:** Keeps working sessions protected from accidental re-logins; isolates `adi.pb`, tokens, and 365-day certs per Apple ID.
- **`ZeroLoader` Desktop Companion (`desktop-loader/`)**
  - One-click USB bootstrap that installs `ZeroStore`, generates/injects pairing records (`.mobiledevicepairing` + `.rppairing` for iOS 17.4–26+), and syncs your live login (`zerostore-session.zsbundle`) — **zero phone login needed**.
  - Drag-and-drop direct `.ipa` signing with `.dylib`/`.deb` tweaks, custom Bundle ID/name, certificate & App ID manager, `.p12` + session export/import, and Home Wi-Fi refresh relay.
- **Fast On-Device Signing, Extensions & 7-Day Auto-Refresh (`ios-app/`)**
  - **Real App Icons (Offline Cached):** Extracts and caches icons directly from `.ipa` archives and `Bundle.main`.
  - **Built-in WireGuard Loopback Proxy (`boringtun`, MIT/BSD-3 compatible):** Because `LocalDevVPN` / `StosVPN` were removed from the App Store, `ZeroStore` includes a pure-Rust UDP loopback server on `127.0.0.1:51820` and a 1-tap **`Export ZeroStore.conf`** button — works worldwide with the free official **WireGuard** App Store app (no paid Apple ID required). Also supports existing `LocalDevVPN` / `StosVPN` installs and `TunnelExtension` (paid IDs).
  - **Sideloaded-Only `My Apps` + Offline Cache:** Keeps your sideloaded apps visible with a `Saved offline` badge even when **WireGuard / LocalDevVPN is off** — no App Store or system app clutter.
  - **No Ghost Reinstalls:** Automatically detects apps you uninstalled from the Home Screen and prunes their cached `.ipa` before refreshing.
  - **Per-Extension Provisioning Profiles:** Signs nested `.appex`/Watch bundles (e.g. `LiveContainer`'s `LiveProcess.appex`, `ZeroStore`'s `TunnelExtension.appex`) cleanly — no `0xe8008015`.
  - **Fast Refresh & Smooth Animations:** Caches device/team lookups per batch, uses fast ZIP repacking (`Stored` for media, deflate level 1 otherwise), and displays orbital ring + 4-step pipeline animations with haptic completion.
  - **LiveContainer JIT-less Compatible:** Export your shared 365-day `.p12` directly from **Account → Export .p12** without revoking or rotating anything.
  - **Tweak Injection & Automation:** `.dylib`/`.deb` injection via `LC_LOAD_DYLIB`, `BGAppRefreshTask`, and Apple Shortcuts **Refresh All Sideloaded Apps**.

---

## Quick Start (Recommended: `ZeroLoader` One-Click Install)

1. **Install USB prerequisites**
   - **Windows 10/11:** Install [iTunes from Apple](https://www.apple.com/itunes/download/win64) *(avoid the Microsoft Store version)* or Apple Devices so `Apple Mobile Device Service` is running.
   - **macOS:** Built-in `usbmuxd` (nothing extra needed).
   - **Linux:** Install `usbmuxd` and `libimobiledevice`.
2. **Download `ZeroLoader`** from [**Releases → Latest**](https://github.com/vyxiro/ZeroStore/releases/latest):
   - Windows: `ZeroLoader_0.1.0_x64-setup.exe` or `.msi`
   - macOS (Apple Silicon): `ZeroLoader_0.1.0_aarch64.dmg`
   - Linux: `ZeroLoader_0.1.0_amd64.AppImage` or `.deb`
3. **Connect your iPhone via USB** and tap **Trust** (enter your passcode).
4. **Sign In** inside `ZeroLoader` (consider using a **dedicated secondary Apple ID** for sideloading).
5. Click **`One-Click Install`** — `ZeroLoader` downloads the latest `ZeroStore.ipa`, signs it with your 365-day cert, installs it, and pushes your live session + pairing files.
6. On your iPhone:
   - Trust the developer profile in **Settings → General → VPN & Device Management**
   - Turn ON **Settings → Privacy & Security → Developer Mode** *(click **Reveal Dev Mode** in `ZeroLoader` if hidden)*
   - Install **WireGuard** from the App Store *(free worldwide)* → open **ZeroStore → Setup → WireGuard → Export ZeroStore.conf** → import into WireGuard → turn the **ZeroStore** tunnel **ON** whenever installing or refreshing apps on-device *(existing **LocalDevVPN** / **StosVPN** users can still pick the **LocalDevVPN** tab)*
7. Open **ZeroStore** — you are **already signed in and paired**.

> **Full walkthrough:** [docs/INSTALL.md](docs/INSTALL.md) (includes manual `.ipa` install, **LiveContainer JIT-less `.p12` export**, Shortcuts automation, and updating).

---

## Using `LiveContainer` (JIT-less Mode)

1. Open **ZeroStore → Account → Signing Certificate (.p12)**.
2. Enter a password and tap **Export .p12** → save to **Files → On My iPhone**.
3. Open **LiveContainer → Settings → JIT-less → Import Certificate** and pick that `.p12`.

ZeroStore and LiveContainer will share the **same 365-day certificate** with no revoking or conflicts.

---

## Troubleshooting

See the full reference in [**docs/TROUBLESHOOTING.md**](docs/TROUBLESHOOTING.md):

| Issue | Quick Fix |
|---|---|
| `-29004` environment mismatch | Auto-rotates up to 4 identities with no cooldown; or click **Reset Anisette** |
| `-20970` / `-20209` | Verify primary email & status at [account.apple.com](https://account.apple.com) / [iforgot.apple.com](https://iforgot.apple.com) |
| `Portal(1100)` expired session | Auto-renews via `apptokens`; otherwise re-run **ZeroLoader → One-Click Install** |
| `0xe8008015` on `.appex` | Update to `v1.0.0`+ (per-extension provisioning profiles built in) |
| `My Apps` says `Saved offline` | Turn **WireGuard (`ZeroStore`)** or **LocalDevVPN** ON before refreshing or installing |
| Windows taskbar shows old icon | Restart Explorer after clearing `%LOCALAPPDATA%\Microsoft\Windows\Explorer\iconcache*.db` |

---

## Security & Privacy

- **100% local credential storage** (iOS Keychain / OS app data directory).
- **Zero telemetry or third-party credential uploads.** Passwords go directly to Apple over TLS pinned with Apple Root CAs (`Root`, `G2`, `G3`).
- Official release binaries are built inside clean ephemeral GitHub Actions runners.
- Full policy: [docs/SECURITY.md](docs/SECURITY.md).

---

## Repository Layout

```text
ZeroStore/
├── branding/                   # Official unified SVG emblem (ZeroStore & ZeroLoader)
├── core-rust/                  # Shared Rust core (auth, portal, signer, device installer)
├── desktop-loader/             # Tauri v2 companion app (Windows / macOS / Linux)
├── ios-app/                    # Native SwiftUI app + optional TunnelExtension
├── config/
│   ├── client-config.json      # Dynamic remote Apple client-info & Anisette V3 failover
│   ├── default-repos.json      # Pre-configured app source repositories
│   └── source.json             # AltStore / iLoader compatible repo manifest
├── docs/                       # Install, troubleshooting, security guides & screenshots
├── scripts/                    # IPA build & source.json generation scripts
└── .github/workflows/          # CI/CD: unsigned ZeroStore.ipa, Pages & desktop releases
```

---

## Building from Source & CLI

### Smoke-Test CLI (`zerostore-cli`)
```powershell
cd core-rust
cargo run --bin zerostore-cli -- config
cargo run --bin zerostore-cli -- health
cargo run --bin zerostore-cli -- login --apple-id you@example.com
cargo run --bin zerostore-cli -- repair --apple-id you@example.com
```

### Run Unit Tests
```powershell
cargo test --manifest-path core-rust/Cargo.toml --lib
```

### Build `ZeroLoader` Desktop App
```powershell
cd desktop-loader
npm ci
npm run tauri build
```

### Build Unsigned `ZeroStore.ipa` (macOS)
```bash
chmod +x scripts/build-ios-ipa.sh
./scripts/build-ios-ipa.sh
```
*(Set `ZEROSTORE_INCLUDE_TUNNEL=0` for a single-App-ID free-account build without `TunnelExtension.appex`.)*

---

## Links

- **GitHub Pages (Live Feed & Config):** [https://vyxiro.github.io/ZeroStore/](https://vyxiro.github.io/ZeroStore/)
- **AltStore / SideStore / iLoader Repo URL:** `https://vyxiro.github.io/ZeroStore/source.json`
- **Remote Config JSON:** `https://vyxiro.github.io/ZeroStore/client-config.json`
