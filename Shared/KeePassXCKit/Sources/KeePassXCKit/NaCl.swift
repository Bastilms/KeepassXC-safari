import Foundation
import JavaScriptCore
import Security

public enum NaClError: Error, Equatable, LocalizedError {
    case resourceMissing(String)
    case scriptFailed(String)
    case invalidLength(String)
    case javaScriptFailed(String)

    public var errorDescription: String? {
        switch self {
        case .resourceMissing(let name): "Missing NaCl resource: \(name)"
        case .scriptFailed(let detail): "Failed to load NaCl script: \(detail)"
        case .invalidLength(let detail): "Invalid NaCl input length: \(detail)"
        case .javaScriptFailed(let detail): "NaCl JavaScript call failed: \(detail)"
        }
    }
}

/// NaCl crypto_box (Curve25519 + XSalsa20-Poly1305) implemented by the upstream tweetnacl-js build,
/// run in a single JavaScriptCore context. All access to the context is serialized by `lock`.
public final class NaCl: @unchecked Sendable {
    public static let nonceLength = 24
    public static let keyLength = 32

    private let lock = NSLock()
    private let context: JSContext

    public init() throws {
        guard let context = JSContext() else {
            throw NaClError.javaScriptFailed("could not create JSContext")
        }
        self.context = context

        let randomBlock: @convention(block) (Int) -> String = { count in
            NaCl.randomBytes(count).base64EncodedString()
        }
        context.setObject(randomBlock, forKeyedSubscript: "kpSwiftRandomBase64" as NSString)

        try Self.evaluate(context, Self.base64Polyfill, name: "base64 polyfill")
        try Self.evaluate(context, try Self.resource(named: "nacl.min"), name: "nacl.min.js")
        try Self.evaluate(context, try Self.resource(named: "nacl-util.min"), name: "nacl-util.min.js")
        try Self.evaluate(context, Self.bridge, name: "bridge")
    }

    /// Returns a new (publicKey, secretKey) pair.
    public func keyPair() throws -> (publicKey: Data, secretKey: Data) {
        let result = try call("keyPair", [])
        guard let values = result.toArray() as? [String], values.count == 2,
              let publicKey = Data(base64Encoded: values[0]),
              let secretKey = Data(base64Encoded: values[1]) else {
            throw NaClError.javaScriptFailed("keyPair returned unexpected data")
        }
        return (publicKey, secretKey)
    }

    /// Encrypts and authenticates `message` from the holder of `secretKey` to the holder of `publicKey`.
    public func box(_ message: Data, nonce: Data, publicKey: Data, secretKey: Data) throws -> Data {
        try Self.validate(nonce, length: Self.nonceLength, name: "nonce")
        try Self.validate(publicKey, length: Self.keyLength, name: "public key")
        try Self.validate(secretKey, length: Self.keyLength, name: "secret key")
        let result = try call("box", [
            message.base64EncodedString(),
            nonce.base64EncodedString(),
            publicKey.base64EncodedString(),
            secretKey.base64EncodedString(),
        ])
        guard !result.isNull, let base64 = result.toString(), let data = Data(base64Encoded: base64) else {
            throw NaClError.javaScriptFailed("box failed")
        }
        return data
    }

    /// Opens a box created by `box`. Returns nil if authentication fails (wrong keys, nonce, or tampered ciphertext).
    public func boxOpen(_ ciphertext: Data, nonce: Data, publicKey: Data, secretKey: Data) throws -> Data? {
        try Self.validate(nonce, length: Self.nonceLength, name: "nonce")
        try Self.validate(publicKey, length: Self.keyLength, name: "public key")
        try Self.validate(secretKey, length: Self.keyLength, name: "secret key")
        let result = try call("boxOpen", [
            ciphertext.base64EncodedString(),
            nonce.base64EncodedString(),
            publicKey.base64EncodedString(),
            secretKey.base64EncodedString(),
        ])
        if result.isNull || result.isUndefined {
            return nil
        }
        guard let base64 = result.toString(), let data = Data(base64Encoded: base64) else {
            throw NaClError.javaScriptFailed("boxOpen returned unexpected data")
        }
        return data
    }

    /// Cryptographically secure random bytes (SecRandomCopyBytes).
    public static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed with status \(status)")
        return Data(bytes)
    }

    // MARK: - JavaScriptCore plumbing

    private func call(_ function: String, _ arguments: [Any]) throws -> JSValue {
        lock.lock()
        defer { lock.unlock() }
        context.exception = nil
        guard let api = context.objectForKeyedSubscript("kpNaCl"),
              let fn = api.objectForKeyedSubscript(function),
              let result = fn.call(withArguments: arguments) else {
            throw NaClError.javaScriptFailed("call to \(function) produced no result")
        }
        if let exception = context.exception {
            context.exception = nil
            throw NaClError.javaScriptFailed(exception.toString() ?? "unknown exception")
        }
        return result
    }

    private static func evaluate(_ context: JSContext, _ source: String, name: String) throws {
        context.exception = nil
        context.evaluateScript(source)
        if let exception = context.exception {
            throw NaClError.scriptFailed("\(name): \(exception.toString() ?? "unknown exception")")
        }
    }

    private static func resource(named name: String) throws -> String {
        guard let url = Bundle.module.url(forResource: name, withExtension: "js")
                ?? Bundle.module.url(forResource: name, withExtension: "js", subdirectory: "Resources") else {
            throw NaClError.resourceMissing(name + ".js")
        }
        return try String(contentsOf: url, encoding: .utf8)
    }

    private static func validate(_ data: Data, length: Int, name: String) throws {
        guard data.count == length else {
            throw NaClError.invalidLength("\(name) must be \(length) bytes, got \(data.count)")
        }
    }

    /// JavaScriptCore has no `self` or atob/btoa. nacl.min.js attaches itself to `self`, and nacl-util
    /// needs atob/btoa to take its browser code path.
    private static let base64Polyfill = """
    var self = this;
    var kpBase64Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    function btoa(input) {
      var s = String(input), out = '';
      for (var i = 0; i < s.length; i += 3) {
        var b1 = s.charCodeAt(i) & 255;
        var hasB2 = i + 1 < s.length, hasB3 = i + 2 < s.length;
        var b2 = hasB2 ? (s.charCodeAt(i + 1) & 255) : 0;
        var b3 = hasB3 ? (s.charCodeAt(i + 2) & 255) : 0;
        out += kpBase64Alphabet.charAt(b1 >> 2);
        out += kpBase64Alphabet.charAt(((b1 & 3) << 4) | (b2 >> 4));
        out += hasB2 ? kpBase64Alphabet.charAt(((b2 & 15) << 2) | (b3 >> 6)) : '=';
        out += hasB3 ? kpBase64Alphabet.charAt(b3 & 63) : '=';
      }
      return out;
    }
    function atob(input) {
      var s = String(input).replace(/=+$/, ''), out = '', buffer = 0, bits = 0;
      for (var i = 0; i < s.length; i++) {
        buffer = ((buffer << 6) | kpBase64Alphabet.indexOf(s.charAt(i))) & 0xffffff;
        bits += 6;
        if (bits >= 8) {
          bits -= 8;
          out += String.fromCharCode((buffer >> bits) & 255);
        }
      }
      return out;
    }
    """

    /// Routes tweetnacl's randomness through SecRandomCopyBytes and exposes the box helpers used from Swift.
    private static let bridge = """
    nacl.setPRNG(function (x, n) {
      var bytes = nacl.util.decodeBase64(kpSwiftRandomBase64(n));
      for (var i = 0; i < n; i++) { x[i] = bytes[i]; }
    });
    var kpNaCl = {
      keyPair: function () {
        var kp = nacl.box.keyPair();
        return [nacl.util.encodeBase64(kp.publicKey), nacl.util.encodeBase64(kp.secretKey)];
      },
      box: function (message, nonce, publicKey, secretKey) {
        var out = nacl.box(nacl.util.decodeBase64(message), nacl.util.decodeBase64(nonce),
                           nacl.util.decodeBase64(publicKey), nacl.util.decodeBase64(secretKey));
        return out ? nacl.util.encodeBase64(out) : null;
      },
      boxOpen: function (ciphertext, nonce, publicKey, secretKey) {
        var out = nacl.box.open(nacl.util.decodeBase64(ciphertext), nacl.util.decodeBase64(nonce),
                                nacl.util.decodeBase64(publicKey), nacl.util.decodeBase64(secretKey));
        return out ? nacl.util.encodeBase64(out) : null;
      }
    };
    """
}

/// Little-endian increment with carry, matching keepassxc-browser's `incrementedNonce` (libsodium utils.c).
public func incrementNonce(_ nonce: Data) -> Data {
    var result = [UInt8](nonce)
    var carry: UInt16 = 1
    for index in result.indices {
        carry += UInt16(result[index])
        result[index] = UInt8(carry & 0xff)
        carry >>= 8
    }
    return Data(result)
}
