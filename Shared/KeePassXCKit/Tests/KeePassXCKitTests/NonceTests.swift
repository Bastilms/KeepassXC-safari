import Foundation
import Testing
@testable import KeePassXCKit

@Suite("Nonce increment")
struct NonceTests {
    @Test func simpleIncrement() {
        #expect(incrementNonce(Data([1, 0, 0, 0])) == Data([2, 0, 0, 0]))
    }

    @Test func carryOverFirstByte() {
        var nonce = Data([0xff, 0x00])
        nonce.append(Data(repeating: 0, count: 22))
        var expected = Data([0x00, 0x01])
        expected.append(Data(repeating: 0, count: 22))
        #expect(incrementNonce(nonce) == expected)
    }

    @Test func carryAcrossSeveralBytes() {
        let nonce = Data([0xff, 0xff, 0x01] + Array(repeating: UInt8(0), count: 21))
        let expected = Data([0x00, 0x00, 0x02] + Array(repeating: UInt8(0), count: 21))
        #expect(incrementNonce(nonce) == expected)
    }

    @Test func overflowWrapsToZero() {
        let nonce = Data(repeating: 0xff, count: 24)
        #expect(incrementNonce(nonce) == Data(repeating: 0, count: 24))
    }

    @Test func inputIsNotMutated() {
        let nonce = Data([0xff, 0x00, 0x00])
        _ = incrementNonce(nonce)
        #expect(nonce == Data([0xff, 0x00, 0x00]))
    }
}
