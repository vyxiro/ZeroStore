# Security & Privacy

ZeroStore and ZeroLoader are built to keep your Apple ID credentials, session tokens, signing certificates, and pairing records **100% local to your own devices**.

## How Your Data Is Stored

| Platform | Location | Contents |
|---|---|---|
| **iOS (`ZeroStore`)** | iOS Keychain (`kSecClassGenericPassword`, `AfterFirstUnlock`) | Per-account isolated `adi.pb`, `device_id`, GrandSlam tokens, optional saved password, 365-day cert & private key, pairing files |
| **iOS (`ZeroStore`)** | App Sandbox (`Documents/SignedApps/` & `Caches/AppIcons/`) | Cached signed `.ipa` archives (auto-pruned when you uninstall an app) and extracted icon PNGs |
| **Desktop (`ZeroLoader`)** | OS App Data Dir (`%LOCALAPPDATA%\ZeroLoader\` on Windows, `~/Library/Application Support/ZeroLoader/` on macOS, `~/.local/share/ZeroLoader/` on Linux) | Per-account isolated state, `adi.pb`, optional saved password, 365-day cert & private key |

## Guarantees

- **No telemetry, analytics, or tracking servers.**
- **No passwords or tokens are ever sent to ZeroStore servers** — authentication talks directly to Apple (`gsa.apple.com`, `developerservices2.apple.com`) over TLS pinned with Apple's official Root CAs (`Apple Root CA`, `G2`, `G3`).
- **Public Anisette V3 servers never receive your Apple ID email or password** — they only exchange machine provisioning challenges (`spim`/`cpim`/`ptm`/`tk`) and mint Anisette headers (`X-Apple-I-MD`, `X-Apple-I-MD-M`).
- **Clean CI releases:** Official binaries on [GitHub Releases](https://github.com/vyxiro/ZeroStore/releases) are compiled from scratch inside ephemeral GitHub Actions runners with zero personal data or developer machine paths.
- **Repository safeguards:** `.gitignore` blocks `*.zsbundle`, `*.p12`, `*.pfx`, `*.mobileprovision`, `*.mobiledevicepairing`, `*.rppairing`, `*.pem`, `*.key`, and `.env*`.

## Best Practices

1. **Use a dedicated secondary Apple ID** for free-tier sideloading.
2. Keep **Session Lock** ON inside `ZeroStore` once signed in to avoid accidental re-logins.
3. Never share your exported `.zsbundle` or `.p12` files publicly — they contain your session tokens and/or signing private key.
4. When using **LiveContainer**, export your `.p12` with a strong password and store it locally under **On My iPhone**.

## Reporting a Vulnerability

If you discover a security issue, please open a private security advisory on GitHub (`Security → Advisories → Report a vulnerability`) rather than posting credentials, tokens, or pairing files in a public issue.
