import Foundation

/// The agent's status, as `GET /v1/status` returns it (ADR-0046).
public struct Status: Codable, Sendable, Equatable {
    /// Changes with every change except the counters; pass it as `since`
    /// to wait for the next one.
    public var revision: UInt64
    public var nodeID: String
    public var hostname: String
    public var publicKey: String
    public var overlayIP: String
    public var network: String
    public var interface: String
    public var overlayIP6: String?
    public var network6: String?
    public var endpoint: String
    public var localEndpoint: String?
    public var server: String
    public var mapVersion: UInt64
    public var lastError: String?
    /// The chosen exit node, whether traffic goes through it now, and the
    /// nodes that can be chosen.
    public var exitNode: String?
    public var exitNodeActive: Bool?
    /// The chosen exit node is unavailable and the agent blocks internet
    /// traffic until it is back (`--exit-node-required`, ADR-0056).
    public var exitNodeBlocked: Bool?
    public var exitNodes: [String]?
    public var offersExit: String?
    public var exitError: String?
    /// Why the routes into the tunnel are not in place; the agent retries
    /// (ADR-0061).
    public var exitDNSBypass: String?
    public var exitDNSRequired: Bool?
    public var routesError: String?
    /// How the relay is reached: "udp", or "https" while UDP to the server
    /// is blocked (ADR-0063).
    public var relayVia: String?
    public var routes: [String]?
    public var localRoutes: [String]?
    public var dnsDomain: String?
    public var dns: String?
    /// The system sends every name to the agent, not only the mesh's
    /// (ADR-0081): read this, not `dns`'s words.
    public var dnsAll: Bool?
    public var serverPins: [String]?
    /// Rules applied to packets from the tunnel, -1 without a policy.
    public var accessRules: Int
    public var dropped: UInt64?
    public var peers: [Peer]

    enum CodingKeys: String, CodingKey {
        case revision, hostname, network, interface, endpoint, server, routes, dns, dropped, peers
        case nodeID = "node_id", publicKey = "public_key", overlayIP = "overlay_ip", overlayIP6 = "overlay_ip6"
        case network6, localEndpoint = "local_endpoint", mapVersion = "map_version", lastError = "last_error"
        case exitNode = "exit_node", exitNodeActive = "exit_node_active", exitNodes = "exit_nodes"
        case offersExit = "offers_exit", exitError = "exit_error", localRoutes = "local_routes"
        case exitDNSBypass = "exit_dns_bypass", exitDNSRequired = "exit_dns_required"
        case exitNodeBlocked = "exit_node_blocked", routesError = "routes_error", relayVia = "relay_via"
        case dnsDomain = "dns_domain", dnsAll = "dns_all", serverPins = "server_pins", accessRules = "access_rules"
    }
}

/// A peer with live WireGuard counters.
public struct Peer: Codable, Sendable, Equatable, Identifiable {
    public var hostname: String
    public var publicKey: String
    public var endpoint: String
    public var exitNode: Bool?
    public var routes: [String]?
    /// Reached through the server's relay.
    public var relayed: Bool?
    public var allowedIPs: [String]
    public var lastHandshake: Date?
    public var rxBytes: UInt64
    public var txBytes: UInt64

    public var id: String { publicKey }

    enum CodingKeys: String, CodingKey {
        case hostname, endpoint, routes, relayed
        case publicKey = "public_key", exitNode = "exit_node", allowedIPs = "allowed_ips"
        case lastHandshake = "last_handshake", rxBytes = "rx_bytes", txBytes = "tx_bytes"
    }
}

/// `GET /v1/version`.
public struct VersionInfo: Codable, Sendable, Equatable {
    public var version: String
    public var commit: String?
    public var buildDate: String?
    public var arch: String?
    public var api: Int
    public var os: String
    public var role: String
    public var embedded: Bool?
    public var canForward: Bool

    enum CodingKeys: String, CodingKey {
        case version, commit, arch, api, os, role, embedded
        case buildDate = "build_date"
        case canForward = "can_forward"
    }
}

/// An error answer: the status code and the agent's message.
public struct APIError: Error, Sendable, Equatable, LocalizedError {
    public var status: Int
    public var message: String
    public var errorDescription: String? { message }

    public init(status: Int, message: String) {
        self.status = status
        self.message = message
    }
}

extension JSONDecoder {
    /// Decodes the agent's JSON: times as RFC 3339 with up to nanoseconds.
    /// One shared decoder: JSONDecoder is safe to use from any thread.
    public static let nimbus: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { decoder in
            let s = try decoder.singleValueContainer().decode(String.self)
            guard let date = parseRFC3339(s) else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "not an RFC 3339 time: \(s)"))
            }
            return date
        }
        return d
    }()
}

/// ISO8601DateFormatter is expensive to create and safe to share.
private let rfc3339 = ISO8601DateFormatter()
let rfc3339Fraction: ISO8601DateFormatter = {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f
}()

/// Parses Go's RFC 3339 times, whose fractions have up to nine digits;
/// ISO8601DateFormatter takes at most three. nil if it is no such time.
public func parseRFC3339(_ s: String) -> Date? {
    var text = s
    if let dot = text.firstIndex(of: "."),
       let end = text[dot...].firstIndex(where: { $0 == "Z" || $0 == "+" || $0 == "-" }) {
        let digits = text[text.index(after: dot)..<end]
        text.replaceSubrange(text.index(after: dot)..<end, with: String((digits + "000").prefix(3)))
    }
    return (text.contains(".") ? rfc3339Fraction : rfc3339).date(from: text)
}
