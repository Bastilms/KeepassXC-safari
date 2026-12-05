import Foundation
import Testing
@testable import KeePassXCKit

@Suite("NaCl crypto_box")
struct NaClTests {
    @Test func roundTripBetweenTwoKeyPairs() throws {
        let nacl = try NaCl()
        let alice = try nacl.keyPair()
        let bob = try nacl.keyPair()
        let nonce = NaCl.randomBytes(NaCl.nonceLength)
        let plaintext = Data(#"{"action":"get-logins","url":"https://example.com"}"#.utf8)

        let ciphertext = try nacl.box(plaintext, nonce: nonce, publicKey: bob.publicKey, secretKey: alice.secretKey)
        #expect(ciphertext != plaintext)

        let opened = try nacl.boxOpen(ciphertext, nonce: nonce, publicKey: alice.publicKey, secretKey: bob.secretKey)
        #expect(opened == plaintext)
    }

    @Test func tamperedCiphertextFails() throws {
        let nacl = try NaCl()
        let alice = try nacl.keyPair()
        let bob = try nacl.keyPair()
        let nonce = NaCl.randomBytes(NaCl.nonceLength)

        var ciphertext = try nacl.box(Data("secret".utf8), nonce: nonce, publicKey: bob.publicKey, secretKey: alice.secretKey)
        ciphertext[ciphertext.count - 1] ^= 0x01

        let opened = try nacl.boxOpen(ciphertext, nonce: nonce, publicKey: alice.publicKey, secretKey: bob.secretKey)
        #expect(opened == nil)
    }

    @Test func wrongNonceFails() throws {
        let nacl = try NaCl()
        let alice = try nacl.keyPair()
        let bob = try nacl.keyPair()
        let nonce = NaCl.randomBytes(NaCl.nonceLength)

        let ciphertext = try nacl.box(Data("secret".utf8), nonce: nonce, publicKey: bob.publicKey, secretKey: alice.secretKey)
        let opened = try nacl.boxOpen(ciphertext, nonce: incrementNonce(nonce), publicKey: alice.publicKey, secretKey: bob.secretKey)
        #expect(opened == nil)
    }

    @Test func keyPairSizes() throws {
        let nacl = try NaCl()
        let pair = try nacl.keyPair()
        #expect(pair.publicKey.count == 32)
        #expect(pair.secretKey.count == 32)
    }

    @Test func rejectsWrongNonceLength() throws {
        let nacl = try NaCl()
        let pair = try nacl.keyPair()
        #expect(throws: NaClError.self) {
            _ = try nacl.box(Data("x".utf8), nonce: Data(count: 8), publicKey: pair.publicKey, secretKey: pair.secretKey)
        }
    }
}
