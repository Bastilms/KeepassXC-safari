import AuthenticationServices
import Foundation
import KeePassXCKit
import Observation
import SafariServices

/// Keychain service name shared with the credential provider.
private let associationService = "KeePassXCSafari"

enum KeychainConfigError: LocalizedError {
    case missingAccessGroup

    var errorDescription: String? {
        "Keychain-Gruppe (KPXCKeychainGroup) fehlt in der Info.plist."
    }
}

/// Reads the shared keychain access group from Info.plist (`KPXCKeychainGroup`).
func keychainAccessGroup() throws -> String {
    guard let group = Bundle.main.object(forInfoDictionaryKey: "KPXCKeychainGroup") as? String, !group.isEmpty else {
        throw KeychainConfigError.missingAccessGroup
    }
    return group
}

private func makeStore() throws -> KeychainAssociationStore {
    KeychainAssociationStore(service: associationService, accessGroup: try keychainAccessGroup())
}

private func runDetached<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await Task.detached(operation: work).value
}

@MainActor
@Observable
final class AppModel {
    private(set) var extensionStatus = "Wird geprüft …"
    private(set) var associationCount = 0
    private(set) var statusMessage = ""
    private(set) var isBusy = false

    private let extensionIdentifier = Bundle.main.bundleIdentifier! + ".Extension"

    func refresh() {
        Task {
            do {
                let state = try await SFSafariExtensionManager.stateOfSafariExtension(withIdentifier: extensionIdentifier)
                extensionStatus = state.isEnabled ? "Aktiviert" : "Deaktiviert"
            } catch {
                extensionStatus = "Nicht verfügbar: \(error.localizedDescription)"
            }
        }
        loadAssociationCount()
    }

    func openSafariPreferences() {
        SFSafariApplication.showPreferencesForExtension(withIdentifier: extensionIdentifier, completionHandler: nil)
    }

    func openAutoFillSettings() {
        Task {
            do {
                try await ASSettingsHelper.openCredentialProviderAppSettings()
            } catch {
                statusMessage = error.localizedDescription
            }
        }
    }

    func connect() {
        perform("Verbinde mit KeePassXC …") {
            let client = try KeePassXCClient()
            try client.changePublicKeys()
            let association = try client.associate()
            let store = try makeStore()
            var all = try store.load()
            all.append(association)
            try store.save(all)
            return "Verbindung hergestellt. Gespeicherte Verbindungen: \(all.count)."
        }
    }

    func checkConnections() {
        perform("Prüfe Verbindungen …") {
            let associations = try makeStore().load()
            guard !associations.isEmpty else {
                return "Keine gespeicherte Verbindung vorhanden."
            }
            let client = try KeePassXCClient()
            try client.changePublicKeys()
            var valid = 0
            for association in associations {
                if try client.testAssociate(association) {
                    valid += 1
                }
            }
            if valid == associations.count {
                return "Alle \(valid) Verbindungen sind gültig."
            }
            return "\(valid) von \(associations.count) Verbindungen sind gültig. Bitte erneut mit KeePassXC verbinden."
        }
    }

    private func perform(_ busyText: String, _ work: @escaping @Sendable () throws -> String) {
        guard !isBusy else { return }
        isBusy = true
        statusMessage = busyText
        Task {
            do {
                statusMessage = try await runDetached(work)
            } catch {
                statusMessage = error.localizedDescription
            }
            isBusy = false
            loadAssociationCount()
        }
    }

    private func loadAssociationCount() {
        Task {
            do {
                associationCount = try await runDetached { try makeStore().load().count }
            } catch {
                statusMessage = error.localizedDescription
            }
        }
    }
}
