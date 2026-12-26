# ZeroStore & ZeroLoader — Complete Installation Guide

This guide walks you through installing **ZeroLoader** on your computer, installing **ZeroStore** onto your iPhone/iPad with **zero re-login needed**, setting up **LocalDevVPN** for 7-day refreshes, and exporting your shared **365-day `.p12` certificate** for LiveContainer.

---

## 1. Prerequisites

| Platform | Required Software |
|---|---|
| **Windows 10 / 11** | [iTunes from Apple](https://www.apple.com/itunes/download/win64) *(avoid the Microsoft Store version)* **or** Apple Devices app so `Apple Mobile Device Service` (`usbmuxd`) runs over USB |
| **macOS** | Built-in `usbmuxd` (no extra driver needed) |
| **Linux** | `usbmuxd`, `libimobiledevice`, `libwebkit2gtk-4.1-dev` (for AppImage/deb) |
| **iPhone / iPad (iOS 16+)** | Passcode enabled, **Developer Mode ON**, USB cable, and **LocalDevVPN** (or StosVPN) for free Apple IDs |

> **Tip (Anti-Lock):** Consider using a **dedicated secondary Apple ID** for sideloading. Keep **Session Lock** turned ON once signed in.

---

## 2. Install `ZeroLoader` (Desktop Companion)

Download the installer for your OS from the [**Latest GitHub Release**](https://github.com/vyxiro/ZeroStore/releases/latest):

- **Windows:** `ZeroLoader_0.1.0_x64-setup.exe` (recommended) or `ZeroLoader_0.1.0_x64_en-US.msi`
- **macOS (Apple Silicon):** `ZeroLoader_0.1.0_aarch64.dmg`
- **Linux:** `ZeroLoader_0.1.0_amd64.AppImage` or `.deb`

### Sign In to `ZeroLoader`
1. Connect your iPhone to your computer via USB and tap **Trust** (enter your passcode).
2. Open **ZeroLoader** and click **Sign In** (Step 2).
3. Enter your Apple ID email & password (use the **Show / Hide** button to double-check typos).
4. Complete the 6-digit 2FA verification prompt (Trusted Device or SMS).
5. Your session, `adi.pb`, and **365-day development certificate** are saved locally in your OS profile directory (`%LOCALAPPDATA%\ZeroLoader\` on Windows).

> If Apple refuses a remote Anisette identity with **`-29004`**, `ZeroLoader` automatically rotates through up to **4 fresh identities** across healthy V3 nodes (`ani.iloader.app`, `ani3.stikstore.app`, `ani.stikstore.app`, `ani.jkcoxson.com`, `mac-ani.jkcoxson.com`, etc.) with **no lockout cooldown**. You can also click **Reset Anisette** anytime to generate a brand-new Device ID while keeping your 365-day cert.

---

## 3. One-Click Install `ZeroStore` onto Your iPhone

1. Make sure your iPhone is plugged in via USB and shows **Connected** in `ZeroLoader`.
2. Click **`One-Click Install`** under **3. Recommended → Install ZeroStore On-Device**.
3. `ZeroLoader` automatically:
   - Fetches the latest unsigned `ZeroStore.ipa` from `source.json`
   - Generates/verifies your USB pairing record (`.mobiledevicepairing` and `.rppairing` on iOS 17.4–26+)
   - Signs `ZeroStore.ipa` (including `TunnelExtension.appex` if bundled) with your **365-day cert**
   - Installs `ZeroStore` onto your iPhone
   - Pushes your live session (`zerostore-session.zsbundle`) + pairing files into ZeroStore's `Documents/` folder

### First Launch on iPhone
1. If prompted **"Untrusted Developer"**, go to **Settings → General → VPN & Device Management → Developer App → Trust**.
2. Enable **Developer Mode**: **Settings → Privacy & Security → Developer Mode → ON** (reboot when prompted).
   - If Developer Mode doesn't appear yet, click **Reveal Dev Mode** in `ZeroLoader → Account & Device`.
3. Open **ZeroStore** on your iPhone:
   - It is **already signed in** with **Session Locked ON** (no phone login needed!)
   - Your pairing record is **already imported**

---

## 4. Enable Loopback VPN: **WireGuard** (Recommended Worldwide)

Because **LocalDevVPN** and **StosVPN** were removed from the App Store, **ZeroStore `v1.1.0`+** ships with a **built-in pure-Rust WireGuard loopback proxy** (`127.0.0.1:51820`, powered by Cloudflare's `boringtun`):

1. Install the free official [**WireGuard** app](https://apps.apple.com/app/wireguard/id1441195209) from the App Store.
2. Open **ZeroStore → Setup** and select **WireGuard** (default for free Apple IDs).
3. Tap **Export ZeroStore.conf (WireGuard)** and import/share it into the **WireGuard** app.
   - *(Note: `ZeroStore.conf` only routes `10.7.0.1/32` — your normal Wi-Fi / cellular internet is untouched.)*
4. Turn the **ZeroStore** tunnel **ON** in the WireGuard app.
5. Return to **ZeroStore → Setup** and tap **Check Connection**:
   - Loopback status shows **Loopback Active** (green)
   - Pairing shows **Yes**
6. Once you turn WireGuard **OFF**, your sideloaded apps **stay visible** in **My Apps** with a subtle **`Saved offline`** badge!

> **Already have LocalDevVPN / StosVPN?** Switch the segmented picker in **Setup** to **LocalDevVPN** — it continues working normally.  
> **Paid Apple Developer account?** Switch to **Built-in** to use `TunnelExtension.appex` with no separate VPN app at all.

---

## 5. Installing Apps & Tweaks

### From the `Store` Tab
1. Open **Store** → pick a repo (or tap `+` to add an AltStore-compatible `source.json` URL).
2. Tap **GET** on any app — ZeroStore downloads, validates, and stages the `.ipa` into **Quick Sign**.
3. Tap **Sign & Install App**. Watch the 4-step pipeline (`Inspect → Provision → Sign → Install`).

### From a Local `.ipa` (with Optional Tweaks)
1. Open **Signer** → **Browse .ipa File** (supports Files app & iCloud Drive).
2. Expand **Optional: Bundle ID, Name & Tweaks** to:
   - Set a custom Bundle ID or display name
   - Attach `.dylib` or `.deb` tweaks (automatically extracted & injected via `LC_LOAD_DYLIB`)
3. Tap **Sign & Install App**.

> Nested app extensions (like `LiveContainer`'s `LiveProcess.appex` or `ZeroStore`'s `TunnelExtension.appex`) automatically receive their own provisioning profiles and entitlements.

---

## 6. Using `LiveContainer` (JIT-less Mode)

LiveContainer needs the **same 365-day `.p12` certificate** that ZeroStore signs with so it never revokes or conflicts with ZeroStore:

1. Open **ZeroStore → Account** → scroll to **Signing Certificate (.p12)**.
2. Enter a password of your choice in the `.p12` password field.
3. Tap **Export .p12** and save it to **Files → On My iPhone**.
4. Open **LiveContainer → Settings → JIT-less → Import Certificate**.
5. Pick the saved `.p12` and enter the same password.

> **No revoking, no re-login:** Exporting reads your cached certificate directly without creating a new CSR. You can also export it on PC from **`ZeroLoader → Account & Device → Export .p12 + Session`**.

---

## 7. 7-Day Auto-Refresh & Apple Shortcuts

1. Keep **LocalDevVPN ON** (or connect it inside your Shortcut).
2. Open **ZeroStore → My Apps** and tap **Refresh All 7-Day Apps** (ZeroStore refreshes itself last so `installd` doesn't kill the batch early).
3. Any app you **uninstall from the Home Screen** is automatically detected and pruned from ZeroStore's refresh cache so it is **never reinstalled**.
4. For hands-free daily refreshes:
   - Open Apple **Shortcuts → Automation → + → Charger → Is Connected**
   - Add action: **Refresh All Sideloaded Apps** (from ZeroStore)
   - Toggle **Run Immediately**

---

## 8. Updating `ZeroStore` Later

- **`ZeroLoader → One-Click Install`** always fetches the latest `source.json` and `ZeroStore.ipa` live from GitHub Pages.
- Your saved session, `adi.pb`, and **365-day certificate** stay intact.
- To bypass GitHub Pages' 10-minute CDN cache immediately after a new release, download `ZeroStore.ipa` from [Releases](https://github.com/vyxiro/ZeroStore/releases/latest) and select it in **`ZeroLoader → Settings → Local ZeroStore.ipa Override`**.
