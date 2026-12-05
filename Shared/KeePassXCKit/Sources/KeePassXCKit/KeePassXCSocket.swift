import Darwin
import Foundation
import Security

public enum KeePassXCSocketError: Error, Equatable, LocalizedError {
    /// No candidate socket path accepted a connection (KeePassXC is not running or browser integration is off).
    case notRunning
    /// A socket accepted a connection, but the process behind it is not a genuine, signed KeePassXC.
    case untrustedPeer
    /// No complete response arrived before the timeout.
    case timeout
    /// KeePassXC sent data that is not a JSON object.
    case invalidResponse(String)
    /// A system call failed.
    case io(String)

    public var errorDescription: String? {
        switch self {
        case .notRunning: "KeePassXC is not running or its browser integration socket is unavailable."
        case .untrustedPeer: "The process behind the KeePassXC socket is not a genuine, signed KeePassXC."
        case .timeout: "KeePassXC did not respond in time."
        case .invalidResponse(let detail): "Invalid response from KeePassXC: \(detail)"
        case .io(let detail): "Socket error: \(detail)"
        }
    }
}

/// Talks to KeePassXC's browser-integration Unix socket. Each `send` opens a fresh connection and closes it.
public struct KeePassXCSocket: Sendable {
    public static let socketName = "org.keepassxc.KeePassXC.BrowserServer"

    private static let statusActions: Set<String> = ["database-locked", "database-unlocked"]
    private static let longRunningActions: Set<String> = ["associate", "passkeys-get", "passkeys-register", "get-logins"]

    /// Code requirement the process listening on the socket must satisfy: the Developer ID-signed KeePassXC app.
    public static let peerRequirement = "identifier \"org.keepassxc.keepassxc\" and anchor apple generic and certificate leaf[subject.OU] = \"G2S7P7J672\""

    public init() {}

    /// Seconds to wait for a response: actions that may show a KeePassXC confirmation dialog get 120 s, others 15 s.
    public static func timeout(for action: String) -> TimeInterval {
        longRunningActions.contains(action) ? 120 : 15
    }

    /// Socket paths to try, in order: the Darwin user temp dir (`confstr`), then every
    /// `/private/var/folders/*/*/T/<socketName>` match (sorted). Only sockets owned by the current user
    /// are returned, and duplicates (e.g. `/var/...` vs `/private/var/...`) are removed.
    /// Inside the App Sandbox `confstr` points at the app container, so the glob is what finds KeePassXC.
    public static func candidatePaths() -> [String] {
        var candidates: [String] = []
        if let darwinTempDir = darwinUserTempDirectory(), let path = socketPath(inDirectory: darwinTempDir) {
            candidates.append(path)
        }
        candidates += globSocketPaths()
        return deduplicated(trustedSocketPaths(candidates))
    }

    /// Joins a temp directory and the socket name, trimming trailing slashes. Returns nil for an empty directory.
    static func socketPath(inDirectory directory: String) -> String? {
        guard !directory.isEmpty else { return nil }
        var base = directory
        while base.hasSuffix("/") {
            base.removeLast()
        }
        return base + "/" + socketName
    }

    /// Keeps only paths that are Unix sockets owned by the current user. `lstat` does not follow symlinks,
    /// so a planted symlink to a real socket is rejected too.
    static func trustedSocketPaths(_ paths: [String]) -> [String] {
        paths.filter(isTrustedSocket(at:))
    }

    static func isTrustedSocket(at path: String) -> Bool {
        var info = stat()
        guard lstat(path, &info) == 0 else { return false }
        return (info.st_mode & S_IFMT) == S_IFSOCK && info.st_uid == getuid()
    }

    /// Removes duplicate paths, keeping the first occurrence. `/var/` and `/private/var/` are treated as equal
    /// because `/var` is a symlink to `/private/var` on macOS.
    static func deduplicated(_ paths: [String]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for path in paths where seen.insert(comparisonKey(for: path)).inserted {
            result.append(path)
        }
        return result
    }

    static func comparisonKey(for path: String) -> String {
        var key = path
        while key.count > 1 && key.hasSuffix("/") {
            key.removeLast()
        }
        if key.hasPrefix("/var/") {
            key = "/private" + key
        }
        return key
    }

    /// Sorted matches of `/private/var/folders/*/*/T/<socketName>`.
    static func globSocketPaths() -> [String] {
        var result = glob_t()
        guard glob("/private/var/folders/*/*/T/" + socketName, 0, nil, &result) == 0 else { return [] }
        defer { globfree(&result) }
        var paths: [String] = []
        for index in 0..<Int(result.gl_pathc) {
            if let entry = result.gl_pathv[index] {
                paths.append(String(cString: entry))
            }
        }
        return paths.sorted()
    }

    /// Sends one JSON request and returns the first response object that is not an unsolicited
    /// database-locked/unlocked notification (unless the request itself is one of those actions).
    public func send(_ request: [String: Any], timeout: TimeInterval) throws -> [String: Any] {
        let payload = try JSONSerialization.data(withJSONObject: request)
        let requestAction = request["action"] as? String
        let deadline = ProcessInfo.processInfo.systemUptime + timeout

        let fd = try connectToFirstAvailable(deadline: deadline)
        defer { Darwin.close(fd) }

        try writeAll(payload, to: fd, deadline: deadline)

        var framer = JSONFramer()
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            try waitForEvent(fd, events: Int16(POLLIN), deadline: deadline)
            let count = chunk.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
            if count < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                throw KeePassXCSocketError.io(Self.describe(errno, call: "recv"))
            }
            if count == 0 {
                throw KeePassXCSocketError.io("KeePassXC closed the connection before responding")
            }

            let objects: [Data]
            do {
                objects = try framer.append(Data(chunk[0..<count]))
            } catch JSONFramingError.messageTooLarge {
                throw KeePassXCSocketError.invalidResponse("response too large")
            }
            for object in objects {
                guard let json = try? JSONSerialization.jsonObject(with: object) as? [String: Any] else {
                    throw KeePassXCSocketError.invalidResponse("message is not a JSON object")
                }
                if let action = json["action"] as? String,
                   Self.statusActions.contains(action),
                   !(requestAction.map { Self.statusActions.contains($0) } ?? false) {
                    continue
                }
                return json
            }
        }
    }

    // MARK: - Connection handling

    private enum ConnectionAttempt {
        /// The path does not accept a connection.
        case unavailable
        /// A connection was made, but the peer failed code-signature verification and was closed.
        case untrusted
        /// A connected, verified, non-blocking descriptor.
        case connected(Int32)
    }

    private func connectToFirstAvailable(deadline: TimeInterval) throws -> Int32 {
        var sawUntrustedPeer = false
        for path in Self.candidatePaths() {
            switch try openConnection(path: path, deadline: deadline) {
            case .connected(let fd):
                return fd
            case .untrusted:
                sawUntrustedPeer = true
            case .unavailable:
                continue
            }
        }
        throw sawUntrustedPeer ? KeePassXCSocketError.untrustedPeer : KeePassXCSocketError.notRunning
    }

    /// Returns a connected, peer-verified non-blocking descriptor. Unconnectable paths give `.unavailable`;
    /// a connected peer that fails `isGenuineKeePassXCPeer(fd:)` is closed and gives `.untrusted`.
    private func openConnection(path: String, deadline: TimeInterval) throws -> ConnectionAttempt {
        var address = sockaddr_un()
        let pathBytes = Array(path.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
            return .unavailable
        }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            for (index, byte) in pathBytes.enumerated() {
                raw[index] = byte
            }
            raw[pathBytes.count] = 0
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw KeePassXCSocketError.io(Self.describe(errno, call: "socket"))
        }
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)

        let result = withUnsafePointer(to: address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if result != 0 {
            let code = errno
            guard code == EINPROGRESS || code == EAGAIN else {
                Darwin.close(fd)
                return .unavailable
            }
            do {
                try waitForEvent(fd, events: Int16(POLLOUT), deadline: deadline)
            } catch {
                Darwin.close(fd)
                throw error
            }
            var socketError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &length)
            guard socketError == 0 else {
                Darwin.close(fd)
                return .unavailable
            }
        }
        guard Self.isGenuineKeePassXCPeer(fd: fd) else {
            Darwin.close(fd)
            return .untrusted
        }
        return .connected(fd)
    }

    /// Checks that the process at the other end of the connected Unix socket `fd` is a genuine, signed KeePassXC.
    /// Uses the peer's audit token (`LOCAL_PEERTOKEN`, see `sys/un.h` in the macOS SDK) so the check refers to the
    /// exact process that accepted the connection, not to a PID that could be reused.
    static func isGenuineKeePassXCPeer(fd: Int32) -> Bool {
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == socklen_t(MemoryLayout<audit_token_t>.size) else {
            return false
        }
        let tokenData = withUnsafeBytes(of: &token) { Data($0) }
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &guest) == errSecSuccess,
              let code = guest else {
            return false
        }
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(peerRequirement as CFString, [], &requirement) == errSecSuccess,
              let requirement else {
            return false
        }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    private func writeAll(_ data: Data, to fd: Int32, deadline: TimeInterval) throws {
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                try waitForEvent(fd, events: Int16(POLLOUT), deadline: deadline)
                let written = Darwin.send(fd, raw.baseAddress! + offset, raw.count - offset, 0)
                if written < 0 {
                    if errno == EINTR || errno == EAGAIN { continue }
                    throw KeePassXCSocketError.io(Self.describe(errno, call: "send"))
                }
                offset += written
            }
        }
    }

    private func waitForEvent(_ fd: Int32, events: Int16, deadline: TimeInterval) throws {
        while true {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            guard remaining > 0 else { throw KeePassXCSocketError.timeout }
            var descriptor = pollfd(fd: fd, events: events, revents: 0)
            let milliseconds = Int32(min(remaining * 1000, Double(Int32.max)).rounded(.up))
            let result = Darwin.poll(&descriptor, 1, milliseconds)
            if result > 0 { return }
            if result == 0 { throw KeePassXCSocketError.timeout }
            if errno == EINTR { continue }
            throw KeePassXCSocketError.io(Self.describe(errno, call: "poll"))
        }
    }

    private static func describe(_ code: Int32, call: String) -> String {
        "\(call) failed: \(String(cString: strerror(code)))"
    }

    private static func darwinUserTempDirectory() -> String? {
        let size = confstr(_CS_DARWIN_USER_TEMP_DIR, nil, 0)
        guard size > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: size)
        guard confstr(_CS_DARWIN_USER_TEMP_DIR, &buffer, size) > 0 else { return nil }
        let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }
}
