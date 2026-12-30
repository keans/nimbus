import Foundation
import XCTest
@testable import NimbusAPI

final class LogFileTests: XCTestCase {
    var dir: URL!

    override func setUp() {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: dir)
    }

    func testAppendAndRead() {
        let f = LogFile(url: dir.appendingPathComponent("Logs/nimbus.log"))
        XCTAssertEqual(f.read(), "")
        f.append("one")
        f.append("two")
        XCTAssertEqual(f.read(), "one\ntwo\n")
        f.clear()
        XCTAssertEqual(f.read(), "")
    }

    func testRotation() {
        let f = LogFile(url: dir.appendingPathComponent("nimbus.log"), maxBytes: 20)
        for i in 0..<10 {
            f.append("line \(i)")
        }
        // Two files at most, the newest lines kept, in order.
        let text = f.read()
        XCTAssertTrue(text.hasSuffix("line 9\n"))
        XCTAssertLessThanOrEqual(text.utf8.count, 2 * 20 + 7)
        let lines = text.split(separator: "\n").map { Int($0.dropFirst(5))! }
        XCTAssertEqual(lines, lines.sorted())
    }

    func testReadLimitStartsAtLine() {
        let f = LogFile(url: dir.appendingPathComponent("nimbus.log"))
        for i in 0..<100 {
            f.append("line \(i)")
        }
        let tail = f.read(limit: 30)
        XCTAssertTrue(tail.hasPrefix("line "))
        XCTAssertTrue(tail.hasSuffix("line 99\n"))
    }

    func testSlogFormat() {
        let f = LogFile(url: dir.appendingPathComponent("nimbus.log"))
        f.log("ERROR", "start failed", ["err": "no route to \"host\"", "network": "abc"], now: Date(timeIntervalSince1970: 0))
        XCTAssertEqual(f.read(), #"time=1970-01-01T00:00:00.000Z level=ERROR msg="start failed" err="no route to \"host\"" network=abc"# + "\n")
        XCTAssertEqual(LogFile.quote(""), #""""#)
        XCTAssertEqual(LogFile.quote("a=b"), #""a=b""#)
    }

    func testFieldsReverseLog() {
        let f = LogFile(url: dir.appendingPathComponent("nimbus.log"))
        f.log("WARN", "peer \"nas\" stale", ["err": "a\\b\nc", "n": "1"])
        let fields = LogFile.fields(f.read().trimmingCharacters(in: .newlines))
        XCTAssertEqual(fields.map(\.key), ["time", "level", "msg", "err", "n"])
        XCTAssertEqual(fields.dropFirst().map(\.value), ["WARN", "peer \"nas\" stale", "a\\b\nc", "1"])
        XCTAssertNotNil(parseRFC3339(fields[0].value))
    }
}

/// A join code as joincode.Code.String writes it: "nj1-" + base64url(JSON)
/// without padding.
func makeJoinCode(_ json: String) -> String {
    "nj1-" + Data(json.utf8).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

final class JoinCodeTests: XCTestCase {
    func code(_ json: String) -> String { makeJoinCode(json) }

    let pin = String(repeating: "ab", count: 32)

    func testValid() throws {
        let c = try JoinCode.parse(code(#"{"s":"https://coord.example.com:8443","f":"\#(pin)","k":"nk-1-x"}"#))
        XCTAssertEqual(c.serverHost, "coord.example.com")
        XCTAssertEqual(c.port, 8443)
        XCTAssertEqual(c.fingerprint, pin)
        XCTAssertTrue(c.isEncrypted)
        XCTAssertFalse(c.hostMayImitate)
        let ca = try JoinCode.parse(code(#"{"s":"https://coord.example.com","k":"k"}"#))
        XCTAssertNil(ca.fingerprint)
        XCTAssertEqual(ca.port, 443)
        XCTAssertFalse(try JoinCode.parse(code(#"{"s":"http://10.0.0.1","k":"k"}"#)).isEncrypted)
        XCTAssertEqual(try JoinCode.parse(code(#"{"s":"https://[fd00::1]:8443","k":"k"}"#)).serverHost, "fd00::1")
    }

    func testReasonsMatchCore() {
        func reason(_ s: String) -> String? {
            do {
                _ = try JoinCode.parse(s)
                return nil
            } catch {
                return (error as? JoinCode.Invalid)?.reason
            }
        }
        XCTAssertEqual(reason("nk-bare-key"), #"not a join code: it must start with "nj1-""#)
        XCTAssertEqual(reason("nj1-"), "join code is damaged (bad base64); copy it again")
        XCTAssertEqual(reason("nj1-ab+c"), "join code is damaged (bad base64); copy it again")
        XCTAssertEqual(reason(code(#"{"s":"https://x","k":"k"}"#) + "="), "join code is damaged (bad base64); copy it again")
        XCTAssertEqual(reason(code("[1]")), "join code is damaged (bad JSON); copy it again")
        XCTAssertEqual(reason(code(#"{"s":"https://x","k":"k","extra":1}"#)), "join code is damaged (bad JSON); copy it again")
        XCTAssertEqual(reason(code(#"{"s":"ftp://x","k":"k"}"#)), #"join code: server URL "ftp://x" is not an http(s) URL"#)
        XCTAssertEqual(reason(code(#"{"s":"https://","k":"k"}"#)), #"join code: server URL "https://" is not an http(s) URL"#)
        XCTAssertEqual(reason(code(#"{"s":"https://x","f":"abc","k":"k"}"#)), "join code: fingerprint must be 64 hex characters, got 3")
        XCTAssertEqual(reason(code(#"{"s":"https://x","f":"\#(String(repeating: "zz", count: 32))","k":"k"}"#)), "join code: fingerprint must be hex")
        XCTAssertEqual(reason(code(#"{"s":"https://x","k":""}"#)), "join code: no auth key")
        XCTAssertEqual(reason(code(#"{"s":"https://x"}"#)), "join code: no auth key")
    }

    func testLookalikeHosts() throws {
        XCTAssertTrue(try JoinCode.parse(code(#"{"s":"https://xn--pple-43d.com","k":"k"}"#)).hostMayImitate)
        XCTAssertTrue(try JoinCode.parse(code(#"{"s":"https://аpple.com","k":"k"}"#)).hostMayImitate)
        XCTAssertEqual(try JoinCode.parse(code(#"{"s":"https://аpple.com","k":"k"}"#)).serverHost, "аpple.com")
        XCTAssertEqual(JoinCode.host(of: "https://user@[fd00::1]:8443/x"), "fd00::1")
        XCTAssertEqual(JoinCode.host(of: "nonsense"), "nonsense")
    }

    func testDebugOption() throws {
        let o = StartOptions(network: "n", debug: true)
        XCTAssertEqual(StartOptions(providerOptions: o.providerOptions), o)
        let obj = try JSONSerialization.jsonObject(with: o.coreJSON(stateDirectory: URL(fileURLWithPath: "/tmp"))) as! [String: Any]
        XCTAssertEqual(obj["debug"] as? Bool, true)
        let off = try JSONSerialization.jsonObject(with: StartOptions().coreJSON(stateDirectory: URL(fileURLWithPath: "/tmp"))) as! [String: Any]
        XCTAssertNil(off["debug"])
    }
}
