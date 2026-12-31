import NetworkExtension
import NimbusAPI
import NimbusCore
import XCTest
@testable import NimbusTunnelKit

final class NimbusTunnelKitTests: XCTestCase {
    func testTunnelSettings() throws {
        let json = """
        {"addresses":["100.80.0.5/16","fd7a:1b2c:3d4e::5/64"],
         "routes":["0.0.0.0/0","10.1.0.0/24","100.80.0.0/16","::/0","fd7a:1b2c:3d4e::/64"],
         "mtu":1280,"dns_servers":["100.80.0.5"],"match_domains":["nimbus.internal","80.100.in-addr.arpa"]}
        """
        let s = try JSONDecoder().decode(NetworkSettings.self, from: Data(json.utf8))
        let ns = try XCTUnwrap(try s.tunnelSettings())
        XCTAssertEqual(ns.mtu, 1280)
        XCTAssertEqual(ns.ipv4Settings?.addresses, ["100.80.0.5"])
        XCTAssertEqual(ns.ipv4Settings?.subnetMasks, ["255.255.0.0"])
        let v4 = try XCTUnwrap(ns.ipv4Settings?.includedRoutes)
        XCTAssertEqual(v4.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" },
                       ["0.0.0.0/0.0.0.0", "10.1.0.0/255.255.255.0", "100.80.0.0/255.255.0.0"])
        XCTAssertEqual(ns.ipv6Settings?.networkPrefixLengths, [64])
        XCTAssertEqual(ns.ipv6Settings?.includedRoutes?.count, 2)
        XCTAssertEqual(ns.dnsSettings?.matchDomains, ["nimbus.internal", "80.100.in-addr.arpa"])
    }

    func testAllNamesAndTeardown() throws {
        let all = NetworkSettings(addresses: ["100.80.0.5/16"], routes: ["100.80.0.0/16"], mtu: 1280, dnsServers: ["100.80.0.5"])
        XCTAssertEqual(try all.tunnelSettings()?.dnsSettings?.matchDomains, [""])
        XCTAssertNil(try NetworkSettings(addresses: [], routes: [], mtu: 1280).tunnelSettings())
        XCTAssertThrowsError(try NetworkSettings(addresses: ["nonsense"], routes: [], mtu: 1280).tunnelSettings())
    }

    func testPrefix() throws {
        XCTAssertEqual(try Prefix("10.1.2.3/20").network, "10.1.0.0")
        XCTAssertEqual(try Prefix("10.1.2.3/20").v4Mask, "255.255.240.0")
        XCTAssertEqual(try Prefix("fd7a:1b2c:3d4e::5/48").network, "fd7a:1b2c:3d4e::")
    }

    func testOptions() throws {
        let opts = StartOptions(providerOptions: ["join_code": " nj1-x\n" as NSString, "hostname": "" as NSString,
                                                  "no_dns": NSNumber(value: true), "exit_node_required": NSNumber(value: true),
                                                  "other": "y" as NSString])
        XCTAssertEqual(opts, StartOptions(joinCode: "nj1-x", noDNS: true, exitNodeRequired: true))
        XCTAssertEqual(StartOptions(providerOptions: opts.providerOptions), opts)
        let data = try opts.coreJSON(stateDirectory: URL(fileURLWithPath: "/tmp/n"))
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        XCTAssertEqual(obj["state_dir"] as? String, "/tmp/n")
        XCTAssertEqual(obj["join_code"] as? String, "nj1-x")
        XCTAssertEqual(obj["no_dns"] as? Bool, true)
        XCTAssertEqual(obj["exit_node_required"] as? Bool, true)
        XCTAssertNil(obj["other"])
        XCTAssertNil(obj["hostname"])
    }

    func testCoreStartCodes() {
        // The core's C codes are TunnelError's.
        XCTAssertEqual(Int(NIMBUS_START_FAILED), TunnelError.Code.startFailed.rawValue)
        XCTAssertEqual(Int(NIMBUS_START_NOT_JOINED), TunnelError.Code.notJoined.rawValue)
    }

    func testCoreLinks() {
        XCTAssertFalse(NimbusTunnel.coreVersion.isEmpty)
    }

    func testNetworkDirectories() throws {
        let base = URL(fileURLWithPath: "/tmp/n", isDirectory: true)
        XCTAssertEqual(try NimbusTunnel.networkDirectory(base: base, network: nil), base)
        XCTAssertEqual(try NimbusTunnel.networkDirectory(base: base, network: "A1-b2").path, "/tmp/n/networks/A1-b2")
        for bad in ["", "..", "a/b", "a.b", String(repeating: "a", count: 65)] {
            XCTAssertThrowsError(try NimbusTunnel.networkDirectory(base: base, network: bad), bad)
        }
    }

    func testForget() throws {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: base) }
        for id in ["a", "b", "c"] {
            let dir = try NimbusTunnel.networkDirectory(base: base, network: id)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try Data("{}".utf8).write(to: dir.appendingPathComponent("settings.json"))
        }
        // The network being started is never deleted; bad IDs and networks
        // without state are ignored.
        try NimbusTunnel.forget(["a", "b", "../x", "gone"], base: base, except: "b")
        let networks = base.appendingPathComponent("networks")
        let left = try FileManager.default.contentsOfDirectory(atPath: networks.path).sorted()
        XCTAssertEqual(left, ["b", "c"])

        // A state that cannot be deleted is reported, and the others are
        // still deleted.
        let d = try NimbusTunnel.networkDirectory(base: base, network: "d")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: networks.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: networks.path) }
        XCTAssertThrowsError(try NimbusTunnel.forget(["c", "d"], base: base, except: nil)) { error in
            XCTAssertEqual(TunnelError.code(of: error), .forgetFailed)
            let message = (error as? TunnelError)?.message ?? ""
            XCTAssertTrue(message.contains("c: ") && message.contains("d: "), message)
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: networks.path)
        try NimbusTunnel.forget(["c", "d"], base: base, except: nil)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: networks.path), ["b"])
    }

    func testInvalidAppMessage() throws {
        // Not UTF-8, and a NUL byte: answered with a 400, not a crash.
        for bad in [Data([0x7b, 0xff, 0xfe, 0x7d]), Data(#"{"method":"GET"\#u{0}}"#.utf8)] {
            let answer = try JSONSerialization.jsonObject(with: NimbusTunnel.answer(bad)) as? [String: Any]
            XCTAssertEqual(answer?["status"] as? Int, 400)
        }
        // The next request still reaches the core, which has no tunnel up.
        let next = try JSONSerialization.jsonObject(with: NimbusTunnel.answer(Data(#"{"method":"GET","path":"/v1/status"}"#.utf8))) as? [String: Any]
        XCTAssertEqual(next?["status"] as? Int, 503)
    }

    func testWaitForCompletion() {
        struct Refused: Error {}
        // Answered at once, with and without an error.
        guard case .done = NimbusTunnel.waitForCompletion(timeout: 1, { $0(nil) }) else { return XCTFail("want done") }
        guard case .failed(let e) = NimbusTunnel.waitForCompletion(timeout: 1, { $0(Refused()) }), e is Refused else {
            return XCTFail("want failed")
        }
        // Answered from another queue, in time.
        guard case .done = NimbusTunnel.waitForCompletion(timeout: 2, { done in
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) { done(nil) }
        }) else { return XCTFail("want done") }

        // Never answered.
        let start = Date()
        guard case .timedOut = NimbusTunnel.waitForCompletion(timeout: 0.1, { _ in }) else { return XCTFail("want timedOut") }
        XCTAssertLessThan(Date().timeIntervalSince(start), 1)

        // Answered too late, then twice: ignored, without a crash.
        let late = expectation(description: "late completion called")
        guard case .timedOut = NimbusTunnel.waitForCompletion(timeout: 0.05, { done in
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) {
                done(Refused())
                done(nil)
                late.fulfill()
            }
        }) else { return XCTFail("want timedOut") }
        wait(for: [late], timeout: 2)
    }

    /// A stop waits for the core only so long: a core that hangs must not
    /// keep the Mac "Disconnecting…".
    func testStopWaitIsBounded() async {
        let queue = DispatchQueue(label: "test", attributes: .concurrent)
        let start = Date()
        let late = await NimbusTunnel.within(0.1, on: queue) { Thread.sleep(forTimeInterval: 1) }
        XCTAssertFalse(late)
        XCTAssertLessThan(Date().timeIntervalSince(start), 0.8)
        let quick = await NimbusTunnel.within(1, on: queue) {}
        XCTAssertTrue(quick)
    }
}
