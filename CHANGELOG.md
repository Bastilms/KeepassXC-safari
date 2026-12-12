# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.1] - 2026-12-12

### Fixed

- AutoFill credential provider: KeePassXC returned error 8 (association failed) and no entries were shown, because the provider requested logins and one-time codes without first confirming its stored connection (`test-associate`).

## [1.0] - 2026-12-05

### Added

- Safari extension based on KeePassXC-Browser 1.10.4.1 (commit 8670b7a), with:
  - Login autofill, and saving of new and updated logins
  - One-time passwords (TOTP)
  - Password generator
  - Passkeys in Safari, via the extension (requires KeePassXC 2.7.7 or later)
- AutoFill credential provider for passwords and one-time codes in the macOS AutoFill menu, in Safari and other apps
- Host app for setup, with a settings window (interface in German)
- Notarized Developer ID DMG for distribution

### Security

- All targets run in the App Sandbox, with a narrow temporary exception that allows only connecting to KeePassXC's browser-integration socket (and listing two levels of `/private/var/folders`)
- Only sockets owned by the current user are used
- The socket peer's code signature is checked; only the official signed KeePassXC build (`org.keepassxc.keepassxc`, team `G2S7P7J672`) is accepted
- The native handler forwards only the 14 protocol actions that KeePassXC-Browser uses, with flat string fields
- Request size limited to 1 MiB; responses capped at 4 MiB

### Known limitations

- Database lock and unlock notifications are not pushed to the extension. It notices a change on the next request.
- Passkeys work only through the Safari extension, not in the native AutoFill dialog. KeePassXC's protocol cannot sign an OS-provided `clientDataHash`.
- The Safari-specific behaviour of some upstream features has not been tested.

### Requirements

macOS 15 or later, Safari 18 or later, and official KeePassXC with **Settings → Browser Integration** enabled. KeePassXC 2.7.7 or later is required for passkeys.
