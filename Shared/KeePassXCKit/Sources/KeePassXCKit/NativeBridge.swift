import Foundation

/// Forwards already-encrypted requests from the Safari web extension handler to KeePassXC unchanged.
public enum NativeBridge {
    /// Actions the KeePassXC-Browser extension sends. Server-only notifications
    /// (database-locked, database-unlocked) are deliberately excluded.
    static let allowedActions: Set<String> = [
        "set-login",
        "get-logins",
        "generate-password",
        "associate",
        "test-associate",
        "get-databasehash",
        "change-public-keys",
        "lock-database",
        "get-database-groups",
        "create-new-group",
        "get-totp",
        "request-autotype",
        "passkeys-register",
        "passkeys-get",
    ]

    /// Maximum serialized size of a request in bytes.
    static let maxRequestSize = 1024 * 1024

    public static func forward(_ request: [String: Any]) -> [String: Any] {
        if let rejection = validate(request) {
            return rejection
        }
        let action = request["action"] as? String ?? ""
        do {
            return try KeePassXCSocket().send(request, timeout: KeePassXCSocket.timeout(for: action))
        } catch {
            return [
                "action": request["action"] ?? "",
                "error": error.localizedDescription,
                "errorCode": "5",
            ]
        }
    }

    /// Returns the rejection response for a request that must not reach KeePassXC,
    /// or nil if the request may be forwarded.
    static func validate(_ request: [String: Any]) -> [String: Any]? {
        guard let action = request["action"] as? String,
              request.values.allSatisfy({ $0 is String }) else {
            return rejection(action: request["action"] as? String ?? "", error: "Invalid request")
        }
        guard allowedActions.contains(action) else {
            return rejection(action: action, error: "Action not allowed")
        }
        guard let data = try? JSONSerialization.data(withJSONObject: request),
              data.count <= maxRequestSize else {
            return rejection(action: action, error: "Invalid request")
        }
        return nil
    }

    private static func rejection(action: String, error: String) -> [String: Any] {
        // 12 = INCORRECT_ACTION in the extension's kpErrors.
        ["action": action, "error": error, "errorCode": "12"]
    }
}
