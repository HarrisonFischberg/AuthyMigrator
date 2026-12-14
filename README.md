# AuthyMigrator

Move your two-factor codes from **Authy** to the **Apple Passwords** app without retyping them. A small Mac app captures Authy's encrypted backup as your iPhone downloads it, decrypts it on the Mac with your backup password, and writes a CSV that Passwords can import.

Nothing is sent anywhere except the traffic your iPhone already sends to Authy. There are no third-party dependencies, no analytics and no update checks.

Allow about 30 minutes. Read **Before you start** first: one step signs you out of Authy, and you need to be able to sign back in.

![The setup screen: proxy address, certificate fingerprint and the steps to follow](docs/screenshots/1-welcome.png)

The screenshots in this README use made-up sample accounts.

## What actually happens, in plain terms

Authy has no export button. What it does have is an encrypted copy of all your tokens stored on Authy's servers, which the Authy app downloads whenever it signs in on a device. This tool catches that download on its way to your phone. The steps:

1. **Your iPhone sends its internet traffic through your Mac.** You change one Wi-Fi setting on the iPhone (the "proxy") so its traffic passes through the AuthyMigrator app on the way out. The Mac is now a middleman.
2. **The iPhone is told to trust the Mac for one website.** Normally a middleman sees only scrambled data, because apps encrypt their connections. You install a temporary certificate on the iPhone that lets the Mac open the connection to `api.authy.com` and nothing else. The certificate expires after 24 hours and you remove it at the end.
3. **You sign in to a fresh install of Authy.** A newly installed Authy has no tokens, so at sign-in it downloads the full encrypted backup from Authy's servers. That download passes through the Mac, and the app keeps a copy. An Authy that is already signed in never re-downloads everything, which is why the reinstall is needed.
4. **You type your Authy backup password into the Mac app.** The backup is still locked at this point. Authy locks each token with a key made from your backup password, so only someone who knows that password can open it. Authy's servers cannot, and neither can this tool without you. The app turns your password into the key (by running it through a function called PBKDF2 a set number of times, together with a random value stored with each token) and uses the key to unlock each token (AES-256, a standard cipher). A wrong password simply fails to unlock anything.
5. **The unlocked tokens are written to a file.** Each token is a "secret", the same value hidden inside the QR code you scanned when you first set up two-factor for that account. The app writes them to a CSV file in the format Apple Passwords imports.
6. **Passwords imports the file** and starts showing the same six-digit codes Authy shows, because both are now computing them from the same secrets.
7. **You undo the setup.** Delete the CSV, click Finish & Clean Up, turn the proxy off and remove the certificate from the iPhone.

Everything in steps 4 and 5 happens on your Mac. Your backup password and the unlocked secrets are never sent anywhere.

| Capturing | Unlocking | Exporting |
| --- | --- | --- |
| ![Tokens appear as Authy signs in](docs/screenshots/2-capturing.png) | ![The backup password prompt](docs/screenshots/3-unlock.png) | ![Export and import instructions](docs/screenshots/4-export.png) |

## Before you start

You need:

- A Mac with macOS 15 or later (the Passwords app imports on the Mac only) and Apple's Command Line Tools (`xcode-select --install`).
- An iPhone with Authy, on the **same Wi-Fi network** as the Mac. Use a network you control, such as home Wi-Fi. Do not do this on public or shared Wi-Fi.
- Your **Authy backup password**. Without it nothing can be decrypted.
- A way to **sign back in to Authy**: access to the phone number on your Authy account for the text or call, or a second device already signed in to Authy that can approve the new one.

Check these in Authy's settings before touching anything else:

1. **Backups are on** (Accounts → Authenticator Backups).
2. **Multi-device is allowed** (Devices → Allow Multi-device). If it is off and this iPhone is your only Authy device, you may be unable to sign back in and have to wait for Twilio's account recovery, which takes at least 24 hours.
3. You know the backup password. If you are unsure, do not test it by changing it.

On the iPhone, turn off **iCloud Private Relay** and any **VPN** until you finish. They route traffic around the proxy.

## Step 1: Build and start the app

```sh
git clone https://github.com/HarrisonFischberg/AuthyMigrator.git
cd AuthyMigrator
./build.sh                      # about 10 seconds, no Xcode project needed
build/AuthyMigrator.app/Contents/MacOS/AuthyMigrator --selftest   # expect "SELFTEST PASSED"
open build/AuthyMigrator.app
```

The app window shows your Mac's address (for example `192.168.1.20`) and a certificate fingerprint. Click **Start Capturing**. If macOS asks whether to allow incoming connections, allow them.

## Step 2: Point the iPhone at the Mac

1. iPhone: Settings → Wi-Fi → ⓘ next to your network → **Configure Proxy → Manual**. Server = the address shown in the app, Port = `8080`. Save.
2. Do this straight after clicking Start Capturing. The proxy serves **only the first device that connects** and refuses every other device on the network. The app's log shows `Paired with <address>`; that address should be your iPhone's (Settings → Wi-Fi → ⓘ → IP Address). If it paired with something else, stop capturing and start again.

## Step 3: Install and trust the certificate

1. On the iPhone, open `http://<mac-address>:8080` in Safari and tap the profile link. Allow the download.
2. Settings → **Profile Downloaded** → Install.
3. Compare the certificate's SHA-256 fingerprint in the profile's details with the one in the Mac app. The profile arrives over plain HTTP, so this comparison is what proves it came from your Mac. If they differ, stop.
4. Settings → General → About → **Certificate Trust Settings** → switch on *AuthyMigrator Root CA*. Installing the profile is not enough; iOS needs this switch too.

**Test it.** In Safari on the iPhone open `https://api.authy.com`. You should see a short "Welcome to the production authy API" message, and the Mac app's log should show `GET / -> 200, 0 token(s)`. If you get a certificate error, the trust switch in step 4 is still off.

## Step 4: Sign in to Authy

Authy sends the token list **only at sign-in**. Opening the app or pulling to refresh returns an empty list, and the log shows `authenticator_tokens -> 200, 0 token(s)`.

1. Delete the Authy app from the iPhone. Your tokens stay in your Authy account.
2. Reinstall Authy from the App Store.
3. With the proxy still set and capture still running, sign in with your phone number and complete the verification.
4. Watch the Mac app. When sign-in completes, the log shows a `Captured:` line for each token.

Afterwards, enter your backup password in Authy when it asks, so Authy keeps working as your fallback.

Leave the backup password unchanged while the proxy is on. Changing it makes Authy rewrite your whole cloud backup, and that should not happen through a capture tool.

## Step 5: Decrypt and export

1. In the Mac app click **Stop & Decrypt** and type your Authy backup password. It is used on the Mac only and cleared after unlocking.
2. Tokens that fail to decrypt, usually ones saved under an older backup password, are listed by name. You can retry them with another password.
3. Leave the format on **Apple Passwords (CSV)** and click **Export CSV…**. Save to a **local** folder such as Downloads. The app warns before saving into a cloud-synced folder. The file holds every secret in plain text: do not open it in a spreadsheet app, and do not email or upload it.

The CSV has the columns `Title,URL,Username,Password,Notes,OTPAuth`. `OTPAuth` is a standard `otpauth://totp/Issuer:account?secret=…&issuer=…` URI. `URL` is filled only when a token's issuer is itself a domain name, and `Password` is always empty. Every decrypted token is exported.

Going somewhere other than Apple Passwords? See [Other export formats](#other-export-formats).

## Step 6: Import into Apple Passwords

1. On the Mac open **Passwords** → **File → Import Passwords from File…** and choose the CSV.
2. Read the result. Passwords reports how many rows it imported and lists any it skipped with their line numbers.

What to expect:

- Rows with no URL and no password import normally.
- A row is **skipped** when Passwords already has an entry for the same website and username. Add those codes by hand: open the existing entry → **Set Up Code…** → enter the setup key. To put the key on the clipboard without displaying it:

  ```sh
  tools/copy-setup-key.sh 20 ~/Downloads/authy.csv    # 20 = the line number Passwords reported
  ```

  Check the entry's name before pasting so you do not replace a different code.
- Tokens that share a secret are both exported, and the duplicate says so in its Notes.

**Verify before you delete anything.** Compare several codes in Passwords with the ones Authy shows, and compare the totals. If the numbers differ, this finds exactly which codes are missing. It prints names only and deletes the Passwords export afterwards:

```sh
# Passwords → File → Export All Passwords to File…, then:
tools/compare-with-passwords.sh ~/Downloads/Passwords.csv ~/Downloads/authy.csv
```

The codes reach the iPhone through iCloud Keychain, usually within a few minutes once the proxy is off.

## Step 7: Clean up

Do all of this. A trusted certificate and a plaintext CSV are the two things not to leave behind.

On the Mac:

1. In the app click **Delete** for each file you exported, or delete them yourself, and empty the Trash.
2. Click **Finish & Clean Up**. It stops the proxy, clears decrypted codes from memory, and deletes the captured backup and the certificate's private key.
3. Quit the app.

![The clean-up screen lists what is left to do on the iPhone](docs/screenshots/5-cleaned.png)

On the iPhone:

1. Settings → Wi-Fi → ⓘ → Configure Proxy → **Off**.
2. Settings → General → About → Certificate Trust Settings → switch *AuthyMigrator Root CA* **off**.
3. Settings → General → VPN & Device Management → *AuthyMigrator Root CA* → **Remove Profile**.
4. Turn iCloud Private Relay and your VPN back on.
5. Open Authy and confirm your tokens are still there.

Keep Authy installed until you have signed in to your important accounts with codes from Passwords. For the accounts that matter most, consider re-enrolling two-factor authentication afterwards: a new secret is the only way to fully retire one that has been in a plaintext file.

## Other export formats

**Only the Apple Passwords CSV is guaranteed.** It is the one format confirmed with a real import (105 tokens into Passwords on macOS). Every other format below is written to that app's published import format and passes the built-in structure checks, but nobody has yet confirmed an import with it. Treat them as untested: after importing, check every code against Authy, and keep Authy until you have.

Pick the format from the menu above the export button.

| Format | For | Status |
| --- | --- | --- |
| Apple Passwords (CSV) | Passwords on macOS 15 or later | **Tested** |
| `otpauth://` list (text) | Ente Auth, Aegis, and other apps with a plain-text import | Untested |
| QR codes (web page) | Google Authenticator, Microsoft Authenticator, anything that scans a QR code | Untested |
| Bitwarden Password Manager (CSV) | Bitwarden vault; the code is attached to a login item | Untested |
| Bitwarden Authenticator (JSON) | The standalone Bitwarden Authenticator app | Untested |
| Proton Authenticator (JSON) | Proton Authenticator | Untested |
| 2FAS backup (`.2fas`) | 2FAS, and apps that import 2FAS backups | Untested |
| Aegis vault (JSON) | Aegis, and apps that import unencrypted Aegis vaults | Untested |

The `otpauth://` list is the most widely accepted: one standard address per line, the same text a setup QR code contains. If your app is not listed, try that first, or the QR page.

1Password is not offered. Its CSV import requires a username, password and website for every login and has no documented column for one-time codes, so a file of codes alone does not fit.

Every export holds your secrets in plain text, whatever the format. The app keeps a delete button for each file it wrote. If you confirm that one of the untested formats imports correctly, please open an issue saying which app and version, so it can be marked tested.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Safari shows a certificate error on `https://api.authy.com`; the log shows `TLS handshake with the iPhone failed (-9831)` | The certificate is installed but not trusted. Switch it on in Certificate Trust Settings. |
| Nothing appears in the log at all | The iPhone is not using the proxy. Check the server address and port, that both devices are on the same Wi-Fi, and that Private Relay and VPN are off. Allow the app through the macOS firewall. |
| Log shows `Refused <address>: capture is paired with another device` | Another device connected first. Stop capturing, start again, and connect from the iPhone straight away. |
| Log shows `authenticator_tokens -> 200, 0 token(s)` | Authy only refreshed. Delete and reinstall Authy, then sign in while capture is running. |
| Some apps on the iPhone stop working while the proxy is set | Expected. The proxy only passes HTTPS on port 443 to public addresses. Everything returns to normal when the proxy is switched off. |
| Decryption fails for every token | Wrong backup password. It is the password Authy asks for when restoring backups, not your phone passcode or Authy PIN. |
| "Privacy Warning" under the Wi-Fi network name afterwards | An iOS notice about that network's privacy settings, usually Private Relay or Private Wi-Fi Address being off for it. Tap ⓘ to see which. |
| You installed a certificate from an older build | Remove the old profile from the iPhone and install the new one. |

**Copy Log** in the app copies what the proxy saw, for sharing when asking for help. The log holds request paths, status codes, token counts and account names. It never holds secrets or your password.

## What the proxy does and does not do

- **Decrypts one host only.** Traffic to `api.authy.com` is TLS-terminated, forwarded unchanged to the real server, and the response is scanned for the encrypted token list. Everything else the iPhone sends is piped through unread.
- **Never writes to Authy on its own.** The proxy originates no requests. It forwards exactly what the Authy app sends, including any changes you make in Authy while it is on, and it drops a request it could not read completely instead of forwarding a partial one.
- **Serves one device.** It accepts the first local-network device that connects, plus the Mac itself, and refuses all others until capture restarts.
- **Is not an open proxy.** Tunnels go only to public addresses on port 443, never to this Mac or to private network ranges.
- **Keeps no traces.** Upstream requests use an ephemeral session: no disk cache, no cookies, no followed redirects. The encrypted capture and the certificate key are stored with mode 0600 in `~/Library/Application Support/AuthyMigrator`, excluded from Time Machine, and deleted by Finish & Clean Up.
- **Uses a throwaway certificate authority.** The CA is valid for 24 hours and name-constrained to `api.authy.com`, so it cannot vouch for any other site. If you take longer than a day, relaunch the app and install the new profile.

Not exported: Authy's own "Authy-native" accounts (7-digit codes that change every 10 seconds, such as Twitch). They are not part of the backup this tool reads.

## Cable mode (optional)

To keep the proxy off your Wi-Fi entirely, start the app with `--cable`:

```sh
open build/AuthyMigrator.app --args --cable
```

It then listens only on the iPhone's USB link and serves only the iPhone at the other end. This needs the iPhone plugged in with **Personal Hotspot → Allow Others to Join** on, and the iPhone must still be joined to a Wi-Fi network, because iOS stores proxy settings per Wi-Fi network. Use the cable address the app shows (usually `172.20.10.x`) as the proxy server.

Cable mode is stricter but less reliable: some iPhones leave Wi-Fi while Personal Hotspot is on, which drops the proxy setting mid-capture. If that happens, use the default mode.

## Development

```sh
./build.sh
build/AuthyMigrator.app/Contents/MacOS/AuthyMigrator --selftest      # no network needed
build/AuthyMigrator.app/Contents/MacOS/AuthyMigrator --proxytest 20  # headless proxy on port 8080 for 20 s
```

`--demo-shots <folder>` regenerates the README screenshots: it shows each screen with made-up sample data and saves a PNG of each. In that mode the app starts no proxy, creates no certificate and reads nothing saved.

Building requires macOS 14 or later. The self-test covers the certificate chain, the CA's name constraint, decryption with and without `unique_iv`, secret clean-up, the layout of every export format, duplicate detection and the proxy's address rules. A `WARN-` line about the name constraint means this macOS is not enforcing it; the 24-hour lifetime still applies.

To force a fresh certificate authority, delete `~/Library/Application Support/AuthyMigrator` and relaunch.

## Acknowledgments

Thanks to [AlexTech01](https://github.com/AlexTech01/Authy-iOS-MiTM) for the original Authy-iOS-MiTM project and to [Breno Farias](https://github.com/BrenoFariasdaSilva/Authy-iOS-MiTM) for his work on the fork. Both projects helped inform AuthyMigrator’s Swift implementation.

## License

AuthyMigrator is licensed under the [Apache License, Version 2.0](LICENSE).
