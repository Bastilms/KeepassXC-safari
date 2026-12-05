#!/usr/bin/env bash
# Baut die Release-Version der App, exportiert sie mit Developer-ID-Signatur,
# erstellt ein DMG, signiert es, notarisiert es und stapelt das Ticket.
#
# Voraussetzungen (einmalig):
#   1. Developer-ID-Application-Zertifikat: Xcode -> Settings -> Accounts ->
#      Manage Certificates -> + -> Developer ID Application
#   2. Notarisierungs-Profil anlegen (fragt nach einem app-spezifischen Passwort):
#      xcrun notarytool store-credentials "keepassxc-safari-notary" --apple-id <Apple-ID> --team-id 9VJJ6ZDWXW
#
# Optional: NOTARY_PROFILE=<name> setzt ein anderes Notarisierungs-Profil.
# Das Skript akzeptiert bewusst keine Passwoerter als Argumente.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

NOTARY_PROFILE="${NOTARY_PROFILE:-keepassxc-safari-notary}"
DIST_DIR="build/dist"
ARCHIVE_PATH="$DIST_DIR/KeePassXCSafari.xcarchive"
EXPORT_OPTIONS="$DIST_DIR/ExportOptions.plist"
EXPORT_DIR="$DIST_DIR/export"
STAGING_DIR="$DIST_DIR/dmg-staging"

fail() {
    echo "Fehler: $*" >&2
    exit 1
}

# Schritt 1: Voraussetzungen pruefen (vor jeder Dateierstellung)
IDENTITIES="$(security find-identity -v -p codesigning || true)"
if ! grep -q "Developer ID Application" <<<"$IDENTITIES"; then
    fail "Kein Zertifikat \"Developer ID Application\" gefunden. Bitte in Xcode unter Settings -> Accounts -> Manage Certificates mit + -> Developer ID Application anlegen."
fi

if ! xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null 2>&1; then
    fail "Notarisierungs-Profil \"$NOTARY_PROFILE\" fehlt oder ist ungueltig. Bitte einmalig ausfuehren: xcrun notarytool store-credentials \"$NOTARY_PROFILE\" --apple-id <Apple-ID> --team-id 9VJJ6ZDWXW"
fi

# Schritt 2: Team-ID aus Config.xcconfig lesen
TEAM_ID="$(awk -F'=' '/^DEVELOPMENT_TEAM[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); print $2; exit }' Config.xcconfig)"
if [ -z "$TEAM_ID" ]; then
    fail "DEVELOPMENT_TEAM ist in Config.xcconfig leer."
fi
echo "Team-ID: $TEAM_ID"

# Schritt 3: Release-Archiv erstellen
rm -rf -- "$DIST_DIR"
mkdir -p -- "$DIST_DIR"
xcodebuild archive \
    -project KeePassXCSafari.xcodeproj \
    -scheme KeePassXCSafari \
    -configuration Release \
    -archivePath "$ARCHIVE_PATH" \
    -allowProvisioningUpdates

# Schritt 4: ExportOptions.plist schreiben und exportieren
cat > "$EXPORT_OPTIONS" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>method</key>
	<string>developer-id</string>
	<key>signingStyle</key>
	<string>automatic</string>
	<key>teamID</key>
	<string>$TEAM_ID</string>
</dict>
</plist>
EOF

xcodebuild -exportArchive \
    -archivePath "$ARCHIVE_PATH" \
    -exportPath "$EXPORT_DIR" \
    -exportOptionsPlist "$EXPORT_OPTIONS" \
    -allowProvisioningUpdates

APP="$EXPORT_DIR/KeePassXCSafari.app"
[ -d "$APP" ] || fail "Exportierte App nicht gefunden: $APP"

# Schritt 5: Signatur und Entitlements pruefen
echo "--- codesign --verify (App)"
codesign --verify --deep --strict --verbose=2 "$APP"

echo "--- Entitlements: App"
codesign -d --entitlements - "$APP"

shopt -s nullglob
for APPEX in "$APP"/Contents/PlugIns/*.appex; do
    echo "--- Entitlements: $(basename "$APPEX")"
    codesign -d --entitlements - "$APPEX"
done
shopt -u nullglob

# Schritt 6: DMG erstellen
VERSION="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$APP/Contents/Info.plist" 2>/dev/null || true)"
VERSION="${VERSION:-dev}"
DMG="$DIST_DIR/KeePassXCSafari-$VERSION.dmg"

rm -rf -- "$STAGING_DIR"
mkdir -p -- "$STAGING_DIR"
cp -R "$APP" "$STAGING_DIR/"
ln -s /Applications "$STAGING_DIR/Applications"

hdiutil create \
    -volname "KeePassXC Safari" \
    -srcfolder "$STAGING_DIR" \
    -format UDZO \
    -ov "$DMG"

rm -rf -- "$STAGING_DIR"

# Schritt 7: DMG mit der Developer-ID-Identitaet des Teams signieren
SIGN_LINE="$(grep "Developer ID Application" <<<"$IDENTITIES" | grep -F "($TEAM_ID)" | head -n 1 || true)"
SIGN_HASH="$(awk '{ print $2 }' <<<"$SIGN_LINE")"
if [ -z "$SIGN_HASH" ]; then
    fail "Kein \"Developer ID Application\"-Zertifikat fuer Team $TEAM_ID gefunden."
fi
codesign --sign "$SIGN_HASH" --timestamp "$DMG"
codesign --verify --verbose=2 "$DMG"

# Schritt 8: Notarisierung
SUBMIT_JSON="$(xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait --output-format json || true)"
PARSED="$(printf '%s' "$SUBMIT_JSON" | /usr/bin/python3 -I -c 'import json, sys; d = json.load(sys.stdin); print(d.get("id", "")); print(d.get("status", ""))' || true)"
SUBMISSION_ID="$(sed -n '1p' <<<"$PARSED")"
STATUS="$(sed -n '2p' <<<"$PARSED")"

if [ -z "$SUBMISSION_ID" ]; then
    echo "$SUBMIT_JSON" >&2
    fail "Notarisierung ergab keine Submission-ID."
fi

echo "Notarisierung: Submission $SUBMISSION_ID, Status: $STATUS"
if [ "$STATUS" != "Accepted" ]; then
    xcrun notarytool log "$SUBMISSION_ID" --keychain-profile "$NOTARY_PROFILE" || true
    fail "Notarisierung nicht akzeptiert (Status: $STATUS)."
fi

# Schritt 9: Ticket anheften und pruefen
xcrun stapler staple "$DMG"
spctl -a -t open --context context:primary-signature -v "$DMG"

echo "Fertig: $PROJECT_ROOT/$DMG"
