import Foundation
import Testing
@testable import KeePassXCKit

@Suite("JSON framing")
struct JSONFramingTests {
    @Test func objectSplitAcrossChunks() throws {
        var framer = JSONFramer()
        var objects: [Data] = []
        for chunk in [#"{"action":"get-"#, #"logins","nonce":"abc"#, #""}"#] {
            objects += try framer.append(Data(chunk.utf8))
        }
        #expect(objects.count == 1)
        #expect(String(decoding: objects[0], as: UTF8.self) == #"{"action":"get-logins","nonce":"abc"}"#)
    }

    @Test func twoObjectsInOneChunk() throws {
        var framer = JSONFramer()
        let objects = try framer.append(Data(#"{"a":1}{"b":2}"#.utf8))
        #expect(objects.map { String(decoding: $0, as: UTF8.self) } == [#"{"a":1}"#, #"{"b":2}"#])
    }

    @Test func incompleteTailIsKeptForNextChunk() throws {
        var framer = JSONFramer()
        let first = try framer.append(Data(#"{"a":1} {"b":"#.utf8))
        #expect(first.count == 1)
        let second = try framer.append(Data(#"2}"#.utf8))
        #expect(second.map { String(decoding: $0, as: UTF8.self) } == [#"{"b":2}"#])
    }

    @Test func bracesAndQuotesInsideStringsAreIgnored() throws {
        let json = #"{"msg":"a } and { brace","quote":"say \"}{\" now","nested":{"x":"\\"}}"#
        var framer = JSONFramer()
        let objects = try framer.append(Data(json.utf8))
        #expect(objects.count == 1)
        #expect(String(decoding: objects[0], as: UTF8.self) == json)
    }

    @Test func escapedBackslashBeforeClosingQuote() throws {
        // The string value ends in an escaped backslash, so the quote after it closes the string.
        var framer = JSONFramer()
        let objects = try framer.append(Data(#"{"p":"c:\\"}{"q":1}"#.utf8))
        #expect(objects.count == 2)
    }

    @Test func whitespaceBetweenObjectsIsDropped() throws {
        var framer = JSONFramer()
        let objects = try framer.append(Data("\n {\"a\":1}\r\n\t{\"b\":2}\n".utf8))
        #expect(objects.map { String(decoding: $0, as: UTF8.self) } == [#"{"a":1}"#, #"{"b":2}"#])
    }

    @Test func byteByByteFeedingYieldsBothObjects() throws {
        var framer = JSONFramer()
        var objects: [Data] = []
        for byte in Data(#"{"a":"x}"}{"b":[1,{"c":2}]}"#.utf8) {
            objects += try framer.append(Data([byte]))
        }
        #expect(objects.map { String(decoding: $0, as: UTF8.self) } == [#"{"a":"x}"}"#, #"{"b":[1,{"c":2}]}"#])
    }

    @Test func unterminatedObjectOverCapThrows() {
        var framer = JSONFramer()
        let chunk = Data(#"{"s":""#.utf8) + Data(repeating: UInt8(ascii: "a"), count: JSONFramer.maxMessageSize)
        #expect(throws: JSONFramingError.messageTooLarge) {
            _ = try framer.append(chunk)
        }
    }

    @Test func largeValidObjectJustUnderCapSucceeds() throws {
        let prefix = #"{"s":""#
        let suffix = #""}"#
        let padding = JSONFramer.maxMessageSize - prefix.utf8.count - suffix.utf8.count - 1
        let json = prefix + String(repeating: "a", count: padding) + suffix
        var framer = JSONFramer()
        var objects: [Data] = []
        // Feed in 64 KiB chunks, as the socket does.
        let bytes = Data(json.utf8)
        var offset = 0
        while offset < bytes.count {
            let end = min(offset + 64 * 1024, bytes.count)
            objects += try framer.append(bytes[offset..<end])
            offset = end
        }
        #expect(objects.count == 1)
        #expect(objects.first == Data(json.utf8))
    }
}
