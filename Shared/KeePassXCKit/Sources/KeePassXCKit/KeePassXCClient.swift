import Foundation

/// Error codes KeePassXC returns in `errorCode`; values match keepassxc-browser's `kpErrors`.
public enum KeePassXCErrorCode: Int, Sendable, Equatable, CaseIterable {
    case unknownError = 0
    case databaseNotOpened = 1
    case databaseHashNotReceived = 2
    case clientPublicKeyNotReceived = 3
    case cannotDecryptMessage = 4
    case timeoutOrNotConnected = 5
    case actionCancelledOrDenied = 6
    case publicKeyNotFound = 7
    case associationFailed = 8
    case keyChangeFailed = 9
    case encryptionKeyUnrecognized = 10
    case noSavedDatabasesFound = 11
    case incorrectAction = 12
    case emptyMessageReceived = 13
    case noURLProvided = 14
    case noLoginsFound = 15
    case noGroupsFound = 16
    case cannotCreateNewGroup = 17
    case noValidUUIDProvided = 18
    case accessToAllEntriesDenied = 19
    case passkeysAttestationNotSupported = 20
    case passkeysCredentialIsExcluded = 21
    case passkeysRequestCanceled = 22
    case passkeysInvalidUserVerification = 23
    case passkeysEmptyPublicKey = 24
    case passkeysInvalidURLProvided = 25
    case passkeysOriginNotAllowed = 26
    case passkeysDomainIsNotValid = 27
    case passkeysDomainRPIDMismatch = 28
    case passkeysNoSupportedAlgorithms = 29
    case passkeysWaitForLifetimer = 30
    case passkeysUnknownError = 31
    case passkeysInvalidChallenge = 32
    case passkeysInvalidUserID = 33
    case cannotUseReferences = 34
    case passkeysEvalByCredentialNotSupported = 35
    case passkeysEvalByCredentialNotEmpty = 36
    case passkeysEvalByCredentialNotFound = 37
}

public struct Login: Equatable, Sendable {
    public let uuid: String
    public let name: String
    public let login: String
    public let password: String
    public let group: String
    /// True when KeePassXC reports a non-empty `totp` value for the entry.
    public let hasTOTP: Bool
}

public enum KeePassXCClientError: Error, Equatable, LocalizedError {
    /// The socket transport failed (see `KeePassXCSocketError`).
    case transport(KeePassXCSocketError)
    /// KeePassXC returned an error code.
    case keePassXC(KeePassXCErrorCode, message: String)
    /// `changePublicKeys()` has not completed, so there is no server public key.
    case notKeyExchanged
    /// `getLogins` was called with no associations.
    case notAssociated
    /// The response nonce does not equal the incremented request nonce.
    case nonceMismatch
    /// The response could not be decrypted with the session keys.
    case decryptionFailed
    /// The response is structurally invalid (missing fields, not success, not JSON).
    case invalidResponse(String)

    public var errorDescription: String? {
        switch self {
        case .transport(let error): error.errorDescription
        case .keePassXC(let code, let message): "KeePassXC error \(code.rawValue) (\(code)): \(message)"
        case .notKeyExchanged: "Public keys have not been exchanged with KeePassXC."
        case .notAssociated: "No associations were provided."
        case .nonceMismatch: "KeePassXC response nonce does not match the request."
        case .decryptionFailed: "Could not decrypt the KeePassXC response."
        case .invalidResponse(let detail): "Invalid KeePassXC response: \(detail)"
        }
    }
}

/// Full encrypted keepassxc-browser protocol. Not thread-safe: use one client from one task at a time.
public final class KeePassXCClient {
    private let socket: KeePassXCSocket
    private let nacl: NaCl
    private let clientPublicKey: Data
    private let clientSecretKey: Data
    private let clientID: Data
    private var serverPublicKey: Data?

    public init(socket: KeePassXCSocket = KeePassXCSocket()) throws {
        self.socket = socket
        self.nacl = try NaCl()
        let pair = try nacl.keyPair()
        clientPublicKey = pair.publicKey
        clientSecretKey = pair.secretKey
        clientID = NaCl.randomBytes(NaCl.nonceLength)
    }

    /// Exchanges public keys with KeePassXC. Must succeed before any other request.
    public func changePublicKeys() throws {
        let nonce = NaCl.randomBytes(NaCl.nonceLength)
        let expectedNonce = incrementNonce(nonce).base64EncodedString()
        let response = try transport([
            "action": "change-public-keys",
            "publicKey": clientPublicKey.base64EncodedString(),
            "nonce": nonce.base64EncodedString(),
            "clientID": clientID.base64EncodedString(),
        ], action: "change-public-keys")

        if let error = Self.error(from: response) {
            throw error
        }
        guard response["success"] as? String == "true" else {
            throw KeePassXCClientError.invalidResponse("success is not true")
        }
        guard response["nonce"] as? String == expectedNonce else {
            throw KeePassXCClientError.nonceMismatch
        }
        guard let publicKeyBase64 = response["publicKey"] as? String,
              let publicKey = Data(base64Encoded: publicKeyBase64),
              publicKey.count == NaCl.keyLength else {
            throw KeePassXCClientError.invalidResponse("missing or malformed server public key")
        }
        serverPublicKey = publicKey
    }

    /// Creates a new identification key pair and registers it with the open database.
    public func associate() throws -> Association {
        let identification = try nacl.keyPair()
        let response = try sendEncrypted("associate", [
            "key": clientPublicKey.base64EncodedString(),
            "idKey": identification.publicKey.base64EncodedString(),
        ])
        guard let id = response["id"] as? String else {
            throw KeePassXCClientError.invalidResponse("associate response has no id")
        }
        return Association(id: id, key: identification.publicKey.base64EncodedString())
    }

    /// Returns true if KeePassXC still recognizes the association. An unrecognized key yields false;
    /// other KeePassXC errors are thrown.
    public func testAssociate(_ association: Association) throws -> Bool {
        do {
            let response = try sendEncrypted("test-associate", [
                "id": association.id,
                "key": association.key,
            ])
            return response["id"] as? String == association.id
        } catch KeePassXCClientError.keePassXC(let code, _)
                    where code == .encryptionKeyUnrecognized || code == .noSavedDatabasesFound {
            return false
        }
    }

    public func getLogins(url: String, submitUrl: String? = nil, associations: [Association]) throws -> [Login] {
        guard !associations.isEmpty else {
            throw KeePassXCClientError.notAssociated
        }
        var payload: [String: Any] = [
            "url": url,
            "keys": associations.map { ["id": $0.id, "key": $0.key] },
        ]
        if let submitUrl {
            payload["submitUrl"] = submitUrl
        }
        let response = try sendEncrypted("get-logins", payload)
        let entries = response["entries"] as? [[String: Any]] ?? []
        return entries.map { entry in
            Login(
                uuid: entry["uuid"] as? String ?? "",
                name: entry["name"] as? String ?? "",
                login: entry["login"] as? String ?? "",
                password: entry["password"] as? String ?? "",
                group: entry["group"] as? String ?? "",
                hasTOTP: !((entry["totp"] as? String) ?? "").isEmpty
            )
        }
    }

    public func getTOTP(uuid: String) throws -> String {
        let response = try sendEncrypted("get-totp", ["uuid": uuid])
        guard let totp = response["totp"] as? String else {
            throw KeePassXCClientError.invalidResponse("get-totp response has no totp")
        }
        return totp
    }

    // MARK: - Protocol internals

    /// Encrypts `payload` (plus `action`) to KeePassXC, sends it, and verifies and decrypts the response.
    private func sendEncrypted(_ action: String, _ payload: [String: Any]) throws -> [String: Any] {
        guard let serverPublicKey else {
            throw KeePassXCClientError.notKeyExchanged
        }
        let nonce = NaCl.randomBytes(NaCl.nonceLength)
        let expected = incrementNonce(nonce)
        let expectedBase64 = expected.base64EncodedString()

        var messageData = payload
        messageData["action"] = action
        let plaintext = try JSONSerialization.data(withJSONObject: messageData)
        let ciphertext = try nacl.box(plaintext, nonce: nonce, publicKey: serverPublicKey, secretKey: clientSecretKey)

        let response = try transport([
            "action": action,
            "message": ciphertext.base64EncodedString(),
            "nonce": nonce.base64EncodedString(),
            "clientID": clientID.base64EncodedString(),
        ], action: action)

        // Unencrypted error replies carry no message.
        guard let messageBase64 = response["message"] as? String else {
            if let error = Self.error(from: response) {
                throw error
            }
            throw KeePassXCClientError.invalidResponse("response has neither message nor error")
        }
        guard response["nonce"] as? String == expectedBase64 else {
            throw KeePassXCClientError.nonceMismatch
        }
        guard let encrypted = Data(base64Encoded: messageBase64),
              let decrypted = try nacl.boxOpen(encrypted, nonce: expected, publicKey: serverPublicKey, secretKey: clientSecretKey) else {
            throw KeePassXCClientError.decryptionFailed
        }
        guard let object = try JSONSerialization.jsonObject(with: decrypted) as? [String: Any] else {
            throw KeePassXCClientError.invalidResponse("decrypted message is not a JSON object")
        }
        if let error = Self.error(from: object) {
            throw error
        }
        guard object["success"] as? String == "true" else {
            throw KeePassXCClientError.invalidResponse("success is not true")
        }
        guard object["nonce"] as? String == expectedBase64 else {
            throw KeePassXCClientError.nonceMismatch
        }
        return object
    }

    private func transport(_ request: [String: Any], action: String) throws -> [String: Any] {
        do {
            return try socket.send(request, timeout: KeePassXCSocket.timeout(for: action))
        } catch let error as KeePassXCSocketError {
            throw KeePassXCClientError.transport(error)
        }
    }

    private static func error(from object: [String: Any]) -> KeePassXCClientError? {
        guard let raw = object["errorCode"] else { return nil }
        let code = intValue(raw) ?? 0
        let message = object["error"] as? String ?? ""
        return .keePassXC(KeePassXCErrorCode(rawValue: code) ?? .unknownError, message: message)
    }

    private static func intValue(_ value: Any) -> Int? {
        if let number = value as? NSNumber { return number.intValue }
        if let string = value as? String { return Int(string) }
        return nil
    }
}
