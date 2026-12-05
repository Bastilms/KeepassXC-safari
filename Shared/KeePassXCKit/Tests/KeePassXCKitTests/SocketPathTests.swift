import Darwin
import Foundation
import Testing
@testable import KeePassXCKit

@Suite("Socket candidate paths")
struct SocketPathTests {
    private let name = "org.keepassxc.KeePassXC.BrowserServer"

    /// Creates a short-named temp directory (sockets need paths under 104 bytes) and removes it again.
    private func withScratchDirectory(_ body: (String) -> Void) {
        var template = Array((NSTemporaryDirectory() + "kpxXXXXXX").utf8CString)
        let directory = template.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }
        let path = String(cString: directory!)
        defer { try? FileManager.default.removeItem(atPath: path) }
        body(path)
    }

    /// Binds a Unix stream socket at `path` and returns its descriptor.
    private func bindSocket(at path: String) -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        precondition(fd >= 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            for (index, byte) in bytes.enumerated() {
                raw[index] = byte
            }
            raw[bytes.count] = 0
        }
        let result = withUnsafePointer(to: address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        precondition(result == 0)
        return fd
    }

    @Test func boundSocketIsTrusted() {
        withScratchDirectory { directory in
            let path = directory + "/s.sock"
            let fd = bindSocket(at: path)
            defer {
                Darwin.close(fd)
                unlink(path)
            }
            #expect(KeePassXCSocket.isTrustedSocket(at: path))
            #expect(KeePassXCSocket.trustedSocketPaths([path]) == [path])
        }
    }

    @Test func regularFileIsRejected() {
        withScratchDirectory { directory in
            let path = directory + "/s.sock"
            #expect(FileManager.default.createFile(atPath: path, contents: Data("x".utf8)))
            #expect(!KeePassXCSocket.isTrustedSocket(at: path))
            #expect(KeePassXCSocket.trustedSocketPaths([path]).isEmpty)
        }
    }

    @Test func directoryIsRejected() {
        withScratchDirectory { directory in
            #expect(!KeePassXCSocket.isTrustedSocket(at: directory))
        }
    }

    @Test func nonexistentPathIsRejected() {
        withScratchDirectory { directory in
            let path = directory + "/missing.sock"
            #expect(!KeePassXCSocket.isTrustedSocket(at: path))
            #expect(KeePassXCSocket.trustedSocketPaths([path]).isEmpty)
        }
    }

    @Test func symlinkToSocketIsRejected() {
        withScratchDirectory { directory in
            let target = directory + "/real.sock"
            let link = directory + "/link.sock"
            let fd = bindSocket(at: target)
            defer {
                Darwin.close(fd)
                unlink(target)
            }
            #expect(symlink(target, link) == 0)
            #expect(!KeePassXCSocket.isTrustedSocket(at: link))
        }
    }

    @Test func variantsOfSameVarPathAreDeduplicated() {
        let paths = KeePassXCSocket.deduplicated([
            "/var/folders/x/T/" + name,
            "/private/var/folders/x/T/" + name,
            "/var/folders/x/T/" + name + "/",
            "/var/folders/y/T/" + name,
        ])
        #expect(paths == [
            "/var/folders/x/T/" + name,
            "/var/folders/y/T/" + name,
        ])
    }

    @Test func confstrPathAndGlobMatchCollapseToOne() {
        let fromConfstr = KeePassXCSocket.socketPath(inDirectory: "/var/folders/cx/abc/T/")
        #expect(fromConfstr == "/var/folders/cx/abc/T/" + name)
        let fromGlob = "/private/var/folders/cx/abc/T/" + name
        #expect(KeePassXCSocket.deduplicated([fromConfstr!, fromGlob]) == [fromConfstr!])
    }

    @Test func emptyDirectoryHasNoSocketPath() {
        #expect(KeePassXCSocket.socketPath(inDirectory: "") == nil)
    }

    @Test func trailingSlashesAreTrimmedFromDirectory() {
        #expect(KeePassXCSocket.socketPath(inDirectory: "/var/folders/x/T//") == "/var/folders/x/T/" + name)
    }

    @Test func connectedPeerThatIsNotKeePassXCIsRejected() {
        withScratchDirectory { directory in
            let path = directory + "/s.sock"
            let server = bindSocket(at: path)
            defer {
                Darwin.close(server)
                unlink(path)
            }
            #expect(listen(server, 1) == 0)

            let client = socket(AF_UNIX, SOCK_STREAM, 0)
            precondition(client >= 0)
            defer { Darwin.close(client) }
            var address = sockaddr_un()
            address.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(path.utf8)
            withUnsafeMutableBytes(of: &address.sun_path) { raw in
                for (index, byte) in bytes.enumerated() {
                    raw[index] = byte
                }
                raw[bytes.count] = 0
            }
            let result = withUnsafePointer(to: address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(client, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            precondition(result == 0)

            #expect(!KeePassXCSocket.isGenuineKeePassXCPeer(fd: client))
        }
    }

    @Test func defaultCandidatesAreUniqueTrustedAndEndWithSocketName() {
        let paths = KeePassXCSocket.candidatePaths()
        #expect(Set(paths).count == paths.count)
        #expect(paths.allSatisfy { $0.hasSuffix("/" + name) && !$0.contains("//") })
        #expect(paths.allSatisfy(KeePassXCSocket.isTrustedSocket(at:)))
    }
}
