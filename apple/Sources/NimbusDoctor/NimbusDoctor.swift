import Foundation
import NimbusAPI
import NimbusCore

/// The connection check of 'nimbus doctor' (ADR-0041), run by the core in
/// the app's own process (ADR-0054): it needs no running tunnel, so it
/// helps most when the tunnel does not start.
public enum NimbusDoctor {
    /// Why the check could not run.
    public struct Failure: Error, Equatable, LocalizedError {
        public var message: String
        public var errorDescription: String? { message }
    }

    /// Checks the way to `server`: name, TCP, TLS against `fingerprints`
    /// (none: the system's CAs), API, clock and UDP; with `status`, the
    /// agent's last error, peers and names too. Takes up to some 20 seconds.
    public static func run(server: String, fingerprints: [String] = [], status: Status? = nil) async throws -> [DoctorCheck] {
        var req: [String: Any] = ["server": server, "fingerprints": fingerprints]
        if let status {
            let enc = JSONEncoder()
            enc.dateEncodingStrategy = .iso8601
            req["status"] = try JSONSerialization.jsonObject(with: enc.encode(status))
        }
        let json = String(decoding: try JSONSerialization.data(withJSONObject: req), as: UTF8.self)
        let answer: String = await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let p = json.withCString { nimbus_doctor(UnsafeMutablePointer(mutating: $0)) }
                defer { nimbus_free(p) }
                cont.resume(returning: p.map { String(cString: $0) } ?? "")
            }
        }
        struct Response: Decodable {
            var checks: [DoctorCheck]?
            var error: String?
        }
        let r = try JSONDecoder().decode(Response.self, from: Data(answer.utf8))
        if let error = r.error {
            throw Failure(message: error)
        }
        return r.checks ?? []
    }
}
