import Foundation
import Security

/// A saved association with a KeePassXC database. `id` is the database identifier returned by `associate`,
/// `key` is the base64 identification public key generated for that association.
public struct Association: Codable, Equatable, Sendable {
    public let id: String
    public let key: String

    public init(id: String, key: String) {
        self.id = id
        self.key = key
    }
}

public protocol AssociationStore {
    func load() throws -> [Association]
    func save(_ associations: [Association]) throws
}

public enum AssociationStoreError: Error, Equatable, LocalizedError {
    case keychain(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .keychain(let status): "Keychain operation failed with status \(status)"
        }
    }
}

/// Stores the association list as JSON in one generic-password item in the data-protection keychain.
public struct KeychainAssociationStore: AssociationStore {
    public let service: String
    public let accessGroup: String?

    private static let account = "keepassxc-associations"

    public init(service: String, accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func load() throws -> [Association] {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess, let data = result as? Data else {
            throw AssociationStoreError.keychain(status)
        }
        return try JSONDecoder().decode([Association].self, from: data)
    }

    public func save(_ associations: [Association]) throws {
        let data = try JSONEncoder().encode(associations)
        let query = baseQuery()
        var status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(addQuery as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw AssociationStoreError.keychain(status)
        }
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: Self.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
}
