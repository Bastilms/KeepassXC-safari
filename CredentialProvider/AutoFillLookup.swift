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

/// Returns true if KeePassXC recognizes at least one of the stored associations.
/// KeePassXC only answers get-logins / get-totp after a successful test-associate in the current session.
private func hasValidAssociation(_ client: KeePassXCClient, _ associations: [Association]) throws -> Bool {
    for association in associations where try client.testAssociate(association) {
        return true
    }
    return false
}

/// Loads the stored associations and asks KeePassXC for entries matching `url`. Blocking; call off the main thread.
func lookupLogins(url: String, keychainGroup: String) throws -> LookupResult {
    let associations = try KeychainAssociationStore(service: associationService, accessGroup: keychainGroup).load()
    guard !associations.isEmpty else {
        return .notConnected
    }
    let client = try KeePassXCClient()
    try client.changePublicKeys()
    guard try hasValidAssociation(client, associations) else {
        return .notConnected
    }
    return .logins(try client.getLogins(url: url, associations: associations))
}

/// Fetches the TOTP code for one entry. Blocking; call off the main thread.
func fetchTOTP(uuid: String, keychainGroup: String) throws -> String {
    let associations = try KeychainAssociationStore(service: associationService, accessGroup: keychainGroup).load()
    guard !associations.isEmpty else {
        throw KeePassXCClientError.notAssociated
    }
    let client = try KeePassXCClient()
    try client.changePublicKeys()
    guard try hasValidAssociation(client, associations) else {
        throw KeePassXCClientError.notAssociated
    }
    return try client.getTOTP(uuid: uuid)
}

func runDetached<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await Task.detached(operation: work).value
}
