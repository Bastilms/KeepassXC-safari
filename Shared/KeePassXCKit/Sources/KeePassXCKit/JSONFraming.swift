import Foundation

/// Thrown when a single incomplete JSON object grows beyond `JSONFramer.maxMessageSize`.
public enum JSONFramingError: Error, Equatable {
    case messageTooLarge
}

/// Incremental framing for the KeePassXC browser socket. KeePassXC writes raw JSON objects
/// without a length prefix, so complete top-level objects are found by brace matching.
///
/// The framer keeps its scan state between calls, so every byte is inspected exactly once.
public struct JSONFramer: Sendable {
    /// Largest single object (in bytes) the framer accepts before it gives up with `JSONFramingError.messageTooLarge`.
    public static let maxMessageSize = 4 * 1024 * 1024

    /// Bytes of the object currently being assembled (empty when outside an object).
    private var current: [UInt8] = []
    private var inObject = false
    private var depth = 0
    private var inString = false
    private var escaped = false

    public init() {}

    /// Feeds the next chunk of bytes and returns every object it completes, in order.
    /// Bytes outside an object are discarded. An incomplete trailing object is kept for the next call.
    /// Braces and quotes inside JSON strings (including escaped quotes) do not affect the nesting depth.
    public mutating func append(_ data: Data) throws -> [Data] {
        var objects: [Data] = []
        for byte in data {
            if !inObject {
                guard byte == UInt8(ascii: "{") else { continue }
                inObject = true
                depth = 1
                inString = false
                escaped = false
                current.removeAll(keepingCapacity: true)
                current.append(byte)
                continue
            }

            current.append(byte)
            guard current.count <= Self.maxMessageSize else {
                throw JSONFramingError.messageTooLarge
            }

            if inString {
                if escaped {
                    escaped = false
                } else if byte == UInt8(ascii: "\\") {
                    escaped = true
                } else if byte == UInt8(ascii: "\"") {
                    inString = false
                }
                continue
            }

            switch byte {
            case UInt8(ascii: "\""):
                inString = true
            case UInt8(ascii: "{"):
                depth += 1
            case UInt8(ascii: "}"):
                depth -= 1
                if depth == 0 {
                    objects.append(Data(current))
                    current.removeAll(keepingCapacity: true)
                    inObject = false
                }
            default:
                break
            }
        }
        return objects
    }
}
