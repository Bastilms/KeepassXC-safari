import AuthenticationServices
import Foundation
import KeePassXCKit

/// Keychain service name shared with the app.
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

enum LookupResult: Sendable {
    case notConnected
    case logins([Login])
}

/// Loads the stored associations and asks KeePassXC for entries matching `url`. Blocking; call off the main thread.
func lookupLogins(url: String, keychainGroup: String) throws -> LookupResult {
    let associations = try KeychainAssociationStore(service: associationService, accessGroup: keychainGroup).load()
    guard !associations.isEmpty else {
        return .notConnected
    }
    let client = try KeePassXCClient()
    try client.changePublicKeys()
    return .logins(try client.getLogins(url: url, associations: associations))
}

/// Fetches the TOTP code for one entry. Blocking; call off the main thread.
func fetchTOTP(uuid: String) throws -> String {
    let client = try KeePassXCClient()
    try client.changePublicKeys()
    return try client.getTOTP(uuid: uuid)
}

func runDetached<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await Task.detached(operation: work).value
}
