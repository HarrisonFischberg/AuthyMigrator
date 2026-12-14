# AuthyMigrator

Move all your two-factor authentication codes from **Authy** to the **Apple Passwords app** — no manual typing, no cloud services, nothing leaves your Mac except the tokens themselves.

## How it works

Authy doesn't export its tokens easily (see my [Colorado AG complaint](https://colorado.gov/pacific/attorneygeneral)). Authy *does* sync an encrypted backup of your tokens through its API — so this app runs a tiny built-in **MITM proxy** on your Mac. Your iPhone points at it over Wi-Fi, Authy's encrypted backup flows through, you type your Authy backup password once, and the app decrypts everything locally into a CSV ready for Apple Passwords import.

- 100% Swift, Apple frameworks only (`Security` / SecureTransport) — no third-party dependencies
- Your CA key + tokens never leave the Mac; decryption happens on-device (PBKDF2-SHA1 + AES-256-CBC)
- Works offline after first build; iPhone just needs Wi-Fi access to your Mac

## Build & run

```sh
./build.sh                      # builds AuthyMigrator.app (~10 s, no Xcode project needed)
open build/AuthyMigrator.app    # or double-click it
```

Requires macOS 14+ and the Command Line Tools (`xcrun` / `swiftc`).

Sanity checks:

```sh
AuthyMigrator --selftest              # cert chain + crypto self-tests (expect "SELFTEST PASSED ✅")
AuthyMigrator --proxytest 20          # headless proxy smoke test on port 8080
```

To force a fresh certificate authority, delete `~/Library/Application Support/AuthyMigrator` and relaunch.

## iPhone setup (one time)

1. **Start capture** in the app on your Mac (click *Start Capturing*). It listens on port 8080 and serves an instructions page at `http://<mac-ip>:8080`.
2. On the iPhone (same Wi-Fi), open `http://<mac-ip>:8080` in Safari and install the **configuration profile** (or AirDrop `ca.der`). Then: Settings → General → About → **Certificate Trust Settings** → enable full trust for *AuthyMigrator Root CA*.
3. Settings → Wi-Fi → ⓘ next to your network → **Configure Proxy → Manual**, server = your Mac's IP, port = `8080`.
4. Open **Authy** and let it sync (Settings → Backup & Sync if needed). The tokens appear in the Mac app automatically.
5. When prompted, type your **Authy backup password** (the one Authy asks for during backup/restore — Settings → Backup & Passwords).

## Export to Apple Passwords

The app writes a CSV with columns `Title,URL,Username,Notes,OTPAuth`, where the `otpauth://` URI carries the secret. Import it:

- **macOS 15+/iOS 18+:** double-click the CSV (or Passwords → ⋯ → Import) and Apple Passwords places each code under *Verification Codes*.
- Or open any row's `otpauth://totp/...` URI on a Mac/iPhone to add it directly.

When done, turn the Wi-Fi proxy back off — everything now lives in your Apple Passwords app.

## Troubleshooting

- **iPhone won't connect:** same Wi-Fi network? macOS firewall allowing the app? Proxy server/port correct?
- **"Certificate not trusted":** enable full trust in Certificate Trust Settings (step 2) — installing alone isn't enough on iOS.
- **No tokens found:** open Authy and force a sync while capture is running; make sure backup was enabled in Authy at least once.