import Foundation
import Network
import NimbusAPI
import XCTest
@testable import NimbusDoctor

final class NimbusDoctorTests: XCTestCase {
    func testRefusedPort() async throws {
        // A port nothing listens on: refused at once.
        let checks = try await NimbusDoctor.run(server: "https://127.0.0.1:9")
        let byName = Dictionary(uniqueKeysWithValues: checks.map { ($0.name, $0) })
        XCTAssertEqual(byName["server address"]?.status, .ok)
        XCTAssertEqual(byName["server tcp"]?.status, .fail)
        XCTAssertNotNil(byName["server tcp"]?.hint)
        XCTAssertNil(byName["server tls"], "TLS checked after TCP failed")
        XCTAssertNil(byName["tun device"], "the app has no TUN device to check")
        XCTAssertNil(byName["agent"], "no status, no agent check")
    }

    func testStatusIsChecked() async throws {
        let json = """
        {"revision":1,"node_id":"n","hostname":"laptop","public_key":"pk","overlay_ip":"100.80.0.5",
         "network":"100.80.0.0/16","interface":"utun4","endpoint":"","server":"https://127.0.0.1:9",
         "map_version":3,"last_error":"revoked","access_rules":-1,"peers":[]}
        """
        let status = try JSONDecoder.nimbus.decode(Status.self, from: Data(json.utf8))
        let checks = try await NimbusDoctor.run(server: "https://127.0.0.1:9", status: status)
        let byName = Dictionary(uniqueKeysWithValues: checks.map { ($0.name, $0) })
        XCTAssertEqual(byName["agent"]?.status, .fail)
        XCTAssertTrue(byName["agent"]?.detail.contains("revoked") ?? false)
        XCTAssertEqual(byName["peers"]?.status, .warn)
    }

    func testBadRequest() async {
        do {
            _ = try await NimbusDoctor.run(server: "ftp://x")
            XCTFail("ftp accepted")
        } catch let f as NimbusDoctor.Failure {
            XCTAssertFalse(f.message.isEmpty)
        } catch {
            XCTFail("\(error)")
        }
    }
}
