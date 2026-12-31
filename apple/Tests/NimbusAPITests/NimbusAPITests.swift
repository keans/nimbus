import XCTest
@testable import NimbusAPI

final class NimbusAPITests: XCTestCase {
    // A status as the Go agent writes it.
    let statusJSON = """
    {"revision":7,"node_id":"abc","hostname":"laptop","public_key":"pk","overlay_ip":"100.80.0.5",
     "network":"100.80.0.0/16","interface":"utun4","endpoint":"203.0.113.7:51820","server":"https://coord:8443",
     "map_version":12,"exit_node":"home","exit_node_active":true,"exit_nodes":["home"],"access_rules":-1,"dns":"network extension, all names","dns_all":true,
     "peers":[{"hostname":"home","public_key":"k2","endpoint":"198.51.100.2:51820","exit_node":true,"relayed":true,
               "allowed_ips":["100.80.0.2/32"],"last_handshake":"2026-12-30T11:46:01.123456789Z","rx_bytes":10,"tx_bytes":20}]}
    """

    func testDecodeStatus() throws {
        let s = try JSONDecoder.nimbus.decode(Status.self, from: Data(statusJSON.utf8))
        XCTAssertEqual(s.revision, 7)
        XCTAssertEqual(s.exitNode, "home")
        XCTAssertEqual(s.accessRules, -1)
        XCTAssertEqual(s.dnsAll, true)
        XCTAssertEqual(s.peers.first?.relayed, true)
        let hs = try XCTUnwrap(s.peers.first?.lastHandshake)
        XCTAssertEqual(hs.timeIntervalSince1970, 1_798_631_161.123, accuracy: 0.001)
    }

    func testRFC3339() {
        XCTAssertNotNil(parseRFC3339("2026-12-30T11:46:01Z"))
        XCTAssertNotNil(parseRFC3339("2026-12-30T11:46:01.5+01:00"))
        XCTAssertNil(parseRFC3339("yesterday"))
    }

    func testEnvelope() throws {
        let req = APIRequest(method: "PUT", path: "/v1/exit-node", body: Data(#"{"node":"home"}"#.utf8))
        let obj = try JSONSerialization.jsonObject(with: req.encoded()) as! [String: Any]
        XCTAssertEqual(obj["path"] as? String, "/v1/exit-node")
        XCTAssertEqual((obj["body"] as? [String: String])?["node"], "home")
        let resp = try APIResponse.decode(Data(#"{"status":403,"body":{"error":"needs the operator role"}}"#.utf8))
        XCTAssertEqual(resp.status, 403)
    }

    struct Fake: Transport {
        let answer: APIResponse
        func roundTrip(_ request: APIRequest) async throws -> APIResponse { answer }
    }

    func testClient() async throws {
        let ok = NimbusClient(transport: Fake(answer: APIResponse(status: 200, body: Data(statusJSON.utf8))))
        let s = try await ok.status(since: 6)
        XCTAssertEqual(s.hostname, "laptop")
        let refused = NimbusClient(transport: Fake(answer: APIResponse(status: 400, body: Data(#"{"error":"not an exit node: x"}"#.utf8))))
        do {
            try await refused.setExitNode("x")
            XCTFail("no error")
        } catch let e as APIError {
            XCTAssertEqual(e, APIError(status: 400, message: "not an exit node: x"))
        }
    }

    func testTunnelErrorCode() {
        let e = TunnelError(.notJoined, "not joined yet")
        XCTAssertEqual(TunnelError.code(of: e), .notJoined)
        XCTAssertEqual((e as NSError).localizedDescription, "not joined yet")
        // As the system may pass it on: wrapped in its own error.
        let wrapped = NSError(domain: "NEVPNConnectionErrorDomain", code: 1, userInfo: [NSUnderlyingErrorKey: e as NSError])
        XCTAssertEqual(TunnelError.code(of: wrapped), .notJoined)
        XCTAssertNil(TunnelError.code(of: NSError(domain: "other", code: 3)))
    }

    func testStartOptionsNetwork() {
        let o = StartOptions(network: "net-1", forget: ["old-1", "old-2"])
        XCTAssertEqual(StartOptions(providerOptions: o.providerOptions), o)
        XCTAssertNil(StartOptions().providerOptions["forget"])
        XCTAssertTrue(StartOptions.isNetworkID(UUID().uuidString))
        XCTAssertFalse(StartOptions.isNetworkID("../etc"))
        XCTAssertFalse(StartOptions.isNetworkID(""))
    }

    func testJoinCode() throws {
        let json = #"{"s":"https://coord.example.com:8443","f":"\#(String(repeating: "ab", count: 32))","k":"nk_secret"}"#
        let code = try XCTUnwrap(JoinCode(" \(makeJoinCode(json))\n"))
        XCTAssertEqual(code.server, "https://coord.example.com:8443")
        XCTAssertEqual(code.serverHost, "coord.example.com")
        XCTAssertEqual(code.fingerprint, String(repeating: "ab", count: 32))
        XCTAssertNil(JoinCode("nj1-!!!"))
        XCTAssertNil(JoinCode("nk_bare-auth-key"))
        XCTAssertNil(JoinCode("nj1-" + Data(#"{"s":"nonsense","k":"x"}"#.utf8).base64EncodedString()))
    }
}
