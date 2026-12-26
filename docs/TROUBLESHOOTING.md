# Troubleshooting & Error Reference

Common Apple GrandSlam, Developer Portal, Anisette, and iOS install errors and how ZeroStore / ZeroLoader handle them.

---

## Apple Sign-In & GrandSlam Errors

### `Apple GrandSlam error (-29004): possible environment mismatch`
- **Meaning:** Apple rejected the synthetic Anisette device identity (`adi.pb` + `Device ID`) at `init` **before** checking your password. This is common during Apple-side `-29004` waves across all sideloaders (iloader, SideStore, atvloadly, xtool).
- **How ZeroStore handles it:** Automatically deletes `adi.pb`, rotates to a fresh `Device ID`, switches to a different healthy V3 Anisette node (including `ani.iloader.app`, `ani3.stikstore.app`, `ani.stikstore.app`, `ani.jkcoxson.com`, `mac-ani.jkcoxson.com`), and tries up to **4 fresh identities** with **no lockout cooldown**.
- **What to do:** Click **Reset Anisette** and retry **Sign In**, or try again shortly / use a dedicated secondary Apple ID.

### `Apple GrandSlam error (-20970): Your account information was entered incorrectly`
- **Meaning:** Apple rejected the Apple ID/session before checking the password.
- **What to do:** Verify you entered your **primary Apple ID email** (not an alias typo), sign in once at [account.apple.com](https://account.apple.com) to confirm the account is active and updated Terms are accepted, and avoid spamming repeated logins.

### `Apple GrandSlam error (-20209 / -20283 / -20751): account has been locked`
- **Meaning:** Apple temporarily locked the account for security reasons.
- **What to do:** Stop retrying immediately, unlock your account at [iforgot.apple.com](https://iforgot.apple.com), then sign in once. ZeroStore enforces a cooldown on real account-lock and wrong-password codes (`-20101`, `-22406`, `-22407`) to prevent worsening the lock.

### `HTTP error 503: Service Temporarily Unavailable`
- **Meaning:** An Anisette node or Apple edge server temporarily rate-limited or returned HTML 503.
- **What to do:** ZeroStore automatically fails over across up to 3 healthy nodes for `502`/`503`/`504`. Wait a moment and retry if all nodes are congested.

---

## Developer Portal Errors

### `Portal(code: 1100): Your session has expired. Please log in.`
- **Meaning:** The `com.apple.gs.xcode.auth` token expired or was paired with a mismatched Anisette node.
- **How ZeroStore handles it:** Automatically attempts silent passwordless token renewal via `o="apptokens"` before clearing stale tokens (preserving your `adi.pb` and 365-day cert).
- **What to do:** If renewal fails, update to the latest `ZeroStore` via **`ZeroLoader → One-Click Install`** (pushes your fresh `.zsbundle` with sticky Anisette node matching) — or export a `.zsbundle` from **`ZeroLoader → Account & Device → Export .p12 + Session`** and import it in **ZeroStore → Account**.

### `Developer error 9401 / Identifier not available`
- **Meaning:** That Bundle ID is already registered by another Apple Developer account.
- **What to do:** ZeroStore automatically appends your Team ID (e.g. `.TEAMID`) and retries.

### `Developer error 7252 / 7460` (Certificate Issues)
- **Meaning:** Free Apple IDs have a maximum number of active development certificates.
- **How ZeroStore handles it:** Reuses your cached 365-day certificate whenever valid, reconciles stale serials automatically, and protects certificates owned by other tools (like SideStore/AltStore) via **cert lock**. To share one cert with LiveContainer, use **Export .p12** / **Import .p12** instead of revoking.

---

## iOS Install & Pairing Errors

### `0xe8008015 (A valid provisioning profile for this executable was not found.)`
- **Meaning:** A nested app extension (e.g., `PlugIns/LiveProcess.appex` inside `LiveContainer`, or `PlugIns/TunnelExtension.appex` inside `ZeroStore`) was signed without its own `embedded.mobileprovision`.
- **Fix:** Update to **ZeroStore `v1.0.0`+** (`de49fc2` or newer), which automatically calls `inspectIpaExtensions` → `prepareExtensionProfiles` → `signIpaWithExtensions` for every nested `.appex`/Watch bundle during both installing and 7-day refreshing.

### `No pairing record` / `os error 54` on iOS 17.4–26+
- **Fix:** Run **`ZeroLoader → One-Click Install`** over USB to generate and inject both `.mobiledevicepairing` and `.rppairing` (RemotePairing + CDTunnel + RSD). Ensure **LocalDevVPN** is enabled when refreshing on-device.

### `My Apps` says `Saved offline` / `Loopback unreachable`
- **Meaning:** Your loopback VPN (**WireGuard** with `ZeroStore.conf` or **LocalDevVPN**) is turned off. Your sideloaded apps remain visible from ZeroStore's local cache.
- **Fix (WireGuard — works worldwide):** Open **Setup → WireGuard**, confirm **Proxy Running (`127.0.0.1:51820`)** (tap **Restart** if iOS suspended it), make sure **ZeroStore** tunnel is **ON** in the official **WireGuard** app, and tap **Check Connection**.
- **Fix (LocalDevVPN):** If you previously downloaded LocalDevVPN, switch to **LocalDevVPN** mode and turn it ON.

### Keyboard won't close inside ZeroStore
- **Fix:** Update to **ZeroStore `v1.0.0`+** (`e3c6eca` or newer), which adds a global **`Done`** button above the keyboard, **scroll-to-dismiss**, and **tap-outside-to-dismiss** on every tab.

### Windows `ZeroLoader` still shows an old taskbar icon after updating
- **Fix:** Close `ZeroLoader`, then run in PowerShell to rebuild Windows 11's icon cache:
  ```powershell
  Stop-Process -Name explorer -Force; Start-Sleep -Milliseconds 800
  Remove-Item "$env:LOCALAPPDATA\Microsoft\Windows\Explorer\iconcache*.db" -Force -ErrorAction SilentlyContinue
  Start-Process explorer.exe
  ```
