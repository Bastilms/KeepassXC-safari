# KeePassXC for Safari

KeePassXC for Safari is a macOS app that connects Safari and macOS AutoFill to the KeePassXC password manager. It contains a Safari web extension based on KeePassXC-Browser, a native handler that forwards the extension's encrypted messages to KeePassXC's local browser-integration socket, and an AutoFill credential provider for passwords and one-time codes. The host app is a small settings window for setup; its interface is in German.

This project is not affiliated with the KeePassXC project. An independent Safari integration also exists: [SafariKeePassXC](https://github.com/mgriesslehner/SafariKeePassXC) uses its own lightweight JavaScript and host-app bridge. This project differs by reusing upstream KeePassXC-Browser, adding passkeys and a native AutoFill provider.

## Features

- Login autofill, and saving of new and updated logins (from the Safari extension)
- One-time passwords (TOTP)
- Password generator
- Passkeys in Safari, via the extension (requires KeePassXC 2.7.7 or later)
- AutoFill credential provider: passwords and one-time codes in the macOS AutoFill menu, in Safari and other apps

## Requirements

- macOS 15 or later
- Safari 18 or later
- KeePassXC with **Settings → Browser Integration** enabled
  - The app only talks to a socket peer whose code signature matches the identifier `org.keepassxc.keepassxc` with team `G2S7P7J672`. This is the official signed KeePassXC build; a self-built or unsigned KeePassXC is rejected by design.
- For passkeys: KeePassXC 2.7.7 or later
- For building from source: Xcode 26 or later (tested with Xcode 27.2) and an Apple Developer Program membership (required for the AutoFill credential provider entitlement)

## Installation

1. Download the DMG from the GitHub Releases page.
   Optionally, check it against the SHA-256 checksum file published next to the DMG (`KeePassXCSafari-<version>.dmg.sha256`). Run this in the download folder:

   ```bash
   shasum -a 256 -c KeePassXCSafari-<version>.dmg.sha256
   ```

   It must print `OK`.
2. Open the DMG and drag `KeePassXCSafari` to `Applications`.
3. Launch the app once.

## Usage and first setup

### Safari extension

1. In Safari, open **Settings → Extensions**, enable **KeePassXC-Browser** and allow website access.
2. Click the KeePassXC-Browser toolbar icon and choose **Connect**. Confirm the request in KeePassXC and give the connection a name.

### AutoFill

1. Unlock your database in KeePassXC.
2. In the KeePassXC for Safari app, click **Mit KeePassXC verbinden** (Connect to KeePassXC) and confirm in KeePassXC.
3. Open **System Settings → General → AutoFill & Passwords** and enable the provider. It may be listed as "KeePassXC AutoFill" or "KeePassXCSafari". If it is missing, quit and reopen System Settings.

## Building from source

Clone the repository with its submodule:

```bash
git clone --recursive https://github.com/Bastilms/KeepassXC-safari.git
```

If you already cloned without `--recursive`:

```bash
git submodule update --init
```

Edit `Config.xcconfig`:

- `DEVELOPMENT_TEAM`: your Apple Developer team ID
- `APP_BUNDLE_ID`: your own reverse-DNS bundle identifier

The extensions use `APP_BUNDLE_ID.Extension` and `APP_BUNDLE_ID.CredentialProvider`. The shared keychain access group is `<TeamID>.<APP_BUNDLE_ID>.shared`.

In the Apple Developer portal, create three explicit App IDs, one for each target. The app App ID (`APP_BUNDLE_ID`) and the credential provider App ID both need the **AutoFill Credential Provider** capability. No App Group is needed.

Open `KeePassXCSafari.xcodeproj`, check **Signing & Capabilities** for all three targets (automatic signing; let Xcode register and fix the identifiers), and build and run the `KeePassXCSafari` scheme.

A build phase runs `scripts/build-extension.sh`, which merges the upstream extension and the Safari overlay into `build/WebExtension`.

Command-line build and tests:

```bash
xcodebuild -project KeePassXCSafari.xcodeproj -scheme KeePassXCSafari -configuration Debug CODE_SIGNING_ALLOWED=NO build
cd Shared/KeePassXCKit && swift test
```

If `xcodebuild` reports "No Accounts", open the project in Xcode and sign the targets once in the GUI.

## Creating a release DMG

Prerequisites (one time):

1. A **Developer ID Application** certificate. The Account Holder creates it in Xcode under **Settings → Accounts → Manage Certificates → + → Developer ID Application**.
2. A notarization keychain profile. Create an app-specific password at account.apple.com, then run:

   ```bash
   xcrun notarytool store-credentials "keepassxc-safari-notary" --apple-id <apple-id> --team-id <TEAMID>
   ```

Build the release:

```bash
./scripts/make-dmg.sh
```

The script creates an archive, exports it with Developer ID signing, builds a DMG, signs it, notarizes it, staples the ticket and runs a Gatekeeper check. The result is `build/dist/KeePassXCSafari-<version>.dmg`. Set the `NOTARY_PROFILE` environment variable to use a notarization profile with a different name.

## Updating upstream KeePassXC-Browser

```bash
cd upstream
git fetch
git checkout <tag>
cd ..
```

Then rebuild, and review the files in `safari-overlay/` against the new upstream versions. The overlay files are full copies of upstream files with small Safari-specific changes, so they must be updated by hand.

Commit the new submodule pin in the main repository once the build works.

## Architecture

- **Safari web extension**: upstream KeePassXC-Browser (`upstream/keepassxc-browser/`) plus the Safari overlay in `safari-overlay/` (six changed files and a manifest). `scripts/build-extension.sh` merges them into `build/WebExtension`.
- **Native handler** (`WebExtensionHandler/`): a Safari web extension app extension that forwards the extension's already-encrypted messages to KeePassXC's socket.
- **AutoFill credential provider** (`CredentialProvider/`): provides passwords and one-time codes to macOS AutoFill. It does not provide passkeys.
- **Host app** (`App/`): shows the extension state, manages the AutoFill connection to KeePassXC and opens the relevant system settings.
- **Shared package** (`Shared/KeePassXCKit/`): the socket client, NaCl encryption (via tweetnacl in JavaScriptCore) and the KeePassXC protocol client.

Project layout:

```
.
├── App/                     Host app (SwiftUI)
├── CredentialProvider/      AutoFill credential provider extension
├── WebExtensionHandler/     Safari web extension native handler
├── Shared/KeePassXCKit/     Shared Swift package (socket, NaCl, protocol client)
├── safari-overlay/          Safari-specific changes to the upstream extension
├── scripts/                 build-extension.sh, make-dmg.sh
├── upstream/                Git submodule: KeePassXC-Browser
├── KeePassXCSafari.xcodeproj
├── Config.xcconfig
├── LICENSE
└── README.md
```

`build/` and `.build/` are generated and not tracked.

## Security

- All three targets run in the App Sandbox.
- A narrow temporary exception (`com.apple.security.temporary-exception.sbpl`) allows only listing `/private/var/folders` (two levels) and connecting to the `…/T/org.keepassxc.KeePassXC.BrowserServer` socket.
- Only sockets owned by the current user are used.
- The socket peer's code signature is checked (see Requirements).
- The native handler forwards only the 14 protocol actions that KeePassXC-Browser uses, with flat string fields and a request size limit of 1 MiB. Responses are capped at 4 MiB.
- Because of the temporary exception, the app cannot be distributed through the Mac App Store. It is distributed as a notarized Developer ID DMG.

## Known limitations

- Database lock and unlock notifications are not pushed to the extension. It notices a change on the next request.
- Passkeys work only through the Safari extension, not in the native AutoFill dialog. KeePassXC's protocol cannot sign an OS-provided `clientDataHash`.
- The Safari-specific behaviour of some upstream features has not been tested.

## License and credits

This project is licensed under GPL-3.0 (see `LICENSE`). It includes and modifies KeePassXC-Browser, which is licensed under GPL-3.0, so the combined work is distributed under the GPL.

Credits:

- KeePassXC-Browser (github.com/keepassxreboot/keepassxc-browser) by the KeePassXC Team, the basis of the Safari extension
- tweetnacl-js, used for NaCl encryption
- KeePassXC, the password manager this project connects to
