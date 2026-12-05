import Foundation
import Testing
@testable import KeePassXCKit

@Suite("NativeBridge request validation")
struct NativeBridgeTests {
    @Test func allowedActionPasses() {
        let request: [String: Any] = [
            "action": "get-logins",
            "message": "ZW5jcnlwdGVk",
            "nonce": "bm9uY2U=",
            "clientID": "Y2xpZW50",
        ]
        #expect(NativeBridge.validate(request) == nil)
    }

    @Test func unknownActionIsRejected() {
        let response = NativeBridge.validate(["action": "shell-exec", "message": "x"])
        #expect(response?["action"] as? String == "shell-exec")
        #expect(response?["error"] as? String == "Action not allowed")
        #expect(response?["errorCode"] as? String == "12")
    }

    @Test func serverOnlyNotificationIsRejected() {
        let response = NativeBridge.validate(["action": "database-locked"])
        #expect(response?["action"] as? String == "database-locked")
        #expect(response?["error"] as? String == "Action not allowed")
        #expect(response?["errorCode"] as? String == "12")
    }

    @Test func missingActionIsRejected() {
        let response = NativeBridge.validate(["message": "x", "nonce": "n"])
        #expect(response?["action"] as? String == "")
        #expect(response?["error"] as? String == "Invalid request")
        #expect(response?["errorCode"] as? String == "12")
    }

    @Test func nonStringActionIsRejected() {
        let response = NativeBridge.validate(["action": 5])
        #expect(response?["error"] as? String == "Invalid request")
        #expect(response?["errorCode"] as? String == "12")
    }

    @Test func nestedDictionaryValueIsRejected() {
        let request: [String: Any] = [
            "action": "get-logins",
            "message": "x",
            "extra": ["nested": "value"],
        ]
        let response = NativeBridge.validate(request)
        #expect(response?["action"] as? String == "get-logins")
        #expect(response?["error"] as? String == "Invalid request")
        #expect(response?["errorCode"] as? String == "12")
    }

    @Test func oversizedRequestIsRejected() {
        let request: [String: Any] = [
            "action": "set-login",
            "message": String(repeating: "a", count: NativeBridge.maxRequestSize + 1),
        ]
        let response = NativeBridge.validate(request)
        #expect(response?["action"] as? String == "set-login")
        #expect(response?["error"] as? String == "Invalid request")
        #expect(response?["errorCode"] as? String == "12")
    }
}
