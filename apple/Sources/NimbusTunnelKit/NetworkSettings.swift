import Foundation
import Network
import NetworkExtension

/// The network settings the core asks for (embed.Settings in Go,
/// ADR-0047), sent whole on every change.
public struct NetworkSettings: Codable, Sendable, Equatable {
    public var addresses: [String]
    public var routes: [String]
    public var mtu: Int
    public var dnsServers: [String]?
    /// Domains the DNS servers answer; with servers and none, every name.
    public var matchDomains: [String]?

    enum CodingKeys: String, CodingKey {
        case addresses, routes, mtu
        case dnsServers = "dns_servers", matchDomains = "match_domains"
    }

    public init(addresses: [String], routes: [String], mtu: Int, dnsServers: [String]? = nil, matchDomains: [String]? = nil) {
        self.addresses = addresses
        self.routes = routes
        self.mtu = mtu
        self.dnsServers = dnsServers
        self.matchDomains = matchDomains
    }

    /// The extension's settings, or nil when the core has taken them all
    /// back (stopping). remote is what the system shows as the server.
    public func tunnelSettings(remote: String = "127.0.0.1") throws -> NEPacketTunnelNetworkSettings? {
        if addresses.isEmpty && routes.isEmpty && (dnsServers ?? []).isEmpty {
            return nil
        }
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remote)
        s.mtu = NSNumber(value: mtu)
        var v4Addrs: [String] = [], v4Masks: [String] = [], v4Routes: [NEIPv4Route] = []
        var v6Addrs: [String] = [], v6Lens: [NSNumber] = [], v6Routes: [NEIPv6Route] = []
        for a in addresses {
            let p = try Prefix(a)
            if p.isV4 {
                v4Addrs.append(p.address)
                v4Masks.append(p.v4Mask)
            } else {
                v6Addrs.append(p.address)
                v6Lens.append(NSNumber(value: p.bits))
            }
        }
        for r in routes {
            let p = try Prefix(r)
            switch (p.isV4, p.bits) {
            case (true, 0): v4Routes.append(.default())
            case (true, _): v4Routes.append(NEIPv4Route(destinationAddress: p.network, subnetMask: p.v4Mask))
            case (false, 0): v6Routes.append(.default())
            case (false, _): v6Routes.append(NEIPv6Route(destinationAddress: p.network, networkPrefixLength: NSNumber(value: p.bits)))
            }
        }
        if !v4Addrs.isEmpty {
            let v4 = NEIPv4Settings(addresses: v4Addrs, subnetMasks: v4Masks)
            v4.includedRoutes = v4Routes
            s.ipv4Settings = v4
        }
        if !v6Addrs.isEmpty {
            let v6 = NEIPv6Settings(addresses: v6Addrs, networkPrefixLengths: v6Lens)
            v6.includedRoutes = v6Routes
            s.ipv6Settings = v6
        }
        if let servers = dnsServers, !servers.isEmpty {
            let dns = NEDNSSettings(servers: servers)
            // [""]: the servers answer every name (ADR-0034).
            dns.matchDomains = (matchDomains ?? []).isEmpty ? [""] : matchDomains
            s.dnsSettings = dns
        }
        return s
    }
}

/// An IP prefix as Go writes it: "100.80.0.5/16", "fd7a::5/64".
struct Prefix: Equatable {
    let address: String
    let bits: Int
    let isV4: Bool
    private let bytes: [UInt8]

    init(_ s: String) throws {
        let parts = s.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let bits = Int(parts[1]) else {
            throw SettingsError.badPrefix(s)
        }
        let addr = String(parts[0])
        if let a = IPv4Address(addr), bits >= 0, bits <= 32 {
            isV4 = true
            bytes = [UInt8](a.rawValue)
        } else if let a = IPv6Address(addr), bits >= 0, bits <= 128 {
            isV4 = false
            bytes = [UInt8](a.rawValue)
        } else {
            throw SettingsError.badPrefix(s)
        }
        address = addr
        self.bits = bits
    }

    /// The network address: the host bits cleared.
    var network: String {
        var b = bytes
        for i in 0..<b.count {
            let keep = max(0, min(8, bits - i * 8))
            b[i] &= keep == 0 ? 0 : UInt8(truncatingIfNeeded: 0xFF << (8 - keep))
        }
        if isV4 {
            return IPv4Address(Data(b))!.debugDescription
        }
        return IPv6Address(Data(b))!.debugDescription
    }

    /// The IPv4 subnet mask, e.g. 255.255.0.0.
    var v4Mask: String {
        let m: UInt32 = bits == 0 ? 0 : ~UInt32(0) << (32 - bits)
        return [24, 16, 8, 0].map { String((m >> UInt32($0)) & 0xFF) }.joined(separator: ".")
    }
}

public enum SettingsError: Error, Equatable {
    case badPrefix(String)
}
