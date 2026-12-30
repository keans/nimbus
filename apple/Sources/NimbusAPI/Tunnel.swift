import Foundation

/// The options the app starts the tunnel with, as `startVPNTunnel(options:)`
/// carries them to the extension (ADR-0048). Both sides use this type, so
/// the keys cannot drift apart.
public struct StartOptions: Sendable, Equatable {
    /// Joins on the first start; later starts use the remembered settings.
    public var joinCode: String?
    public var hostname: String?
    /// The exit node by host name, "off" for none; nil keeps the choice.
    public var exitNode: String?
    public var noDNS: Bool?
    /// Blocks internet traffic while the exit node is unavailable, instead
    /// of sending it out directly (ADR-0056). nil: off.
    public var exitNodeRequired: Bool?
    /// Which network to start: each has its own state, so the app can
    /// switch between joined networks (ADR-0050). nil: the single network
    /// of earlier versions. See `isNetworkID`.
    public var network: String?
    /// Networks whose state the extension deletes before starting: the
    /// ones the user removed.
    public var forget: [String]
    /// The core logs at debug level (ADR-0054).
    public var debug: Bool

    public init(joinCode: String? = nil, hostname: String? = nil, exitNode: String? = nil, noDNS: Bool? = nil,
                exitNodeRequired: Bool? = nil, network: String? = nil, forget: [String] = [], debug: Bool = false) {
        self.joinCode = joinCode
        self.hostname = hostname
        self.exitNode = exitNode
        self.noDNS = noDNS
        self.exitNodeRequired = exitNodeRequired
        self.network = network
        self.forget = forget
        self.debug = debug
    }

    enum Key {
        static let joinCode = "join_code", hostname = "hostname", exitNode = "exit_node", noDNS = "no_dns"
        static let exitNodeRequired = "exit_node_required"
        static let network = "network", forget = "forget", debug = "debug"
    }

    /// A network ID is 1-64 letters, digits and '-', such as a UUID: it
    /// names a directory.
    public static func isNetworkID(_ s: String) -> Bool {
        (1...64).contains(s.count) && s.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
    }

    /// For `startVPNTunnel(options:)`: strings trimmed, empty ones left out.
    public var providerOptions: [String: NSObject] {
        var o: [String: NSObject] = [Key.joinCode: joinCode, Key.hostname: hostname, Key.exitNode: exitNode,
                                     Key.network: network]
            .compactMapValues { $0.flatMap(Self.clean) as NSString? }
        if let noDNS {
            o[Key.noDNS] = NSNumber(value: noDNS)
        }
        if let exitNodeRequired {
            o[Key.exitNodeRequired] = NSNumber(value: exitNodeRequired)
        }
        if !forget.isEmpty {
            o[Key.forget] = forget as NSArray
        }
        if debug {
            o[Key.debug] = NSNumber(value: true)
        }
        return o
    }

    /// Reads what `startTunnel(options:)` received; other keys are ignored.
    public init(providerOptions o: [String: NSObject]?) {
        func string(_ key: String) -> String? { (o?[key] as? String).flatMap(Self.clean) }
        self.init(joinCode: string(Key.joinCode), hostname: string(Key.hostname), exitNode: string(Key.exitNode),
                  noDNS: (o?[Key.noDNS] as? NSNumber)?.boolValue,
                  exitNodeRequired: (o?[Key.exitNodeRequired] as? NSNumber)?.boolValue, network: string(Key.network),
                  forget: (o?[Key.forget] as? [String]) ?? [], debug: (o?[Key.debug] as? NSNumber)?.boolValue ?? false)
    }

    /// The core's options (embed.Options in Go) for the state directory.
    public func coreJSON(stateDirectory: URL) throws -> Data {
        var obj: [String: Any] = ["state_dir": stateDirectory.path]
        obj[Key.joinCode] = joinCode
        obj[Key.hostname] = hostname
        obj[Key.exitNode] = exitNode
        obj[Key.noDNS] = noDNS
        obj[Key.exitNodeRequired] = exitNodeRequired
        if debug {
            obj[Key.debug] = true
        }
        return try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    }

    private static func clean(_ s: String) -> String? {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.isEmpty ? nil : t
    }
}

/// Why the tunnel failed to start or stopped (ADR-0048). The extension
/// throws it; the app gets it back from `fetchLastDisconnectError`.
public struct TunnelError: Error, Sendable, Equatable, CustomNSError, LocalizedError {
    public enum Code: Int, Sendable {
        case startFailed = 1
        /// The core stopped by itself, e.g. revoked or removed.
        case stopped = 2
        /// No remembered server and no join code: ask for a join code.
        case notJoined = 3
        /// The state of a network in `StartOptions.forget` could not be
        /// deleted; the message names it. The tunnel did not start
        /// (ADR-0060).
        case forgetFailed = 4
    }

    public static let domain = "nimbus"

    public var code: Code
    public var message: String

    public init(_ code: Code, _ message: String) {
        self.code = code
        self.message = message
    }

    public static var errorDomain: String { domain }
    public var errorCode: Int { code.rawValue }
    public var errorUserInfo: [String: Any] { [NSLocalizedDescriptionKey: message] }
    public var errorDescription: String? { message }

    /// The code of a TunnelError in error or the errors it wraps: the
    /// system may pass it on as the underlying error of its own.
    public static func code(of error: Error) -> Code? {
        var e: NSError? = error as NSError
        while let ns = e {
            if ns.domain == domain, let c = Code(rawValue: ns.code) {
                return c
            }
            e = ns.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return nil
    }
}

/// What a join code from `nimbus authkeys create` carries (ADR-0020), read
/// and checked as the core does (joincode.Parse), so the app can show the
/// server before anything is sent to it.
public struct JoinCode: Sendable, Equatable {
    public var server: String
    /// The pinned certificate's SHA-256, 64 hex digits; nil: the system's
    /// certificate authorities vouch for the server.
    public var fingerprint: String?

    /// Why a text is not a join code, in the core's words.
    public struct Invalid: Error, Equatable, LocalizedError {
        public var reason: String
        public var errorDescription: String? { reason }
    }

    /// Decodes and checks a join code.
    public static func parse(_ text: String) throws -> JoinCode {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.hasPrefix("nj1-") else {
            throw Invalid(reason: "not a join code: it must start with \"nj1-\"")
        }
        // base64url without padding, as Go's RawURLEncoding.
        let rest = t.dropFirst(4)
        let alphabet = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        var b64 = rest.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        b64 += String(repeating: "=", count: (4 - b64.count % 4) % 4)
        guard !rest.isEmpty, rest.allSatisfy(alphabet.contains), rest.count % 4 != 1,
              let data = Data(base64Encoded: b64) else {
            throw Invalid(reason: "join code is damaged (bad base64); copy it again")
        }
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(obj.keys).isSubset(of: ["s", "f", "k"]),
              let server = obj["s"] as? String,
              obj["f"] == nil || obj["f"] is String,
              obj["k"] == nil || obj["k"] is String else {
            throw Invalid(reason: "join code is damaged (bad JSON); copy it again")
        }
        let parts = Authority(server)
        guard let scheme = parts?.scheme, scheme == "https" || scheme == "http", parts?.host.isEmpty == false else {
            throw Invalid(reason: "join code: server URL \"\(server)\" is not an http(s) URL")
        }
        let fingerprint = (obj["f"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        if let fingerprint {
            guard fingerprint.count == 64 else {
                throw Invalid(reason: "join code: fingerprint must be 64 hex characters, got \(fingerprint.count)")
            }
            guard fingerprint.allSatisfy(\.isHexDigit) else {
                throw Invalid(reason: "join code: fingerprint must be hex")
            }
        }
        guard let key = obj["k"] as? String, !key.isEmpty else {
            throw Invalid(reason: "join code: no auth key")
        }
        return JoinCode(server: server, fingerprint: fingerprint)
    }

    /// nil if the text is not a valid join code.
    public init?(_ text: String) {
        guard let c = try? JoinCode.parse(text) else { return nil }
        self = c
    }

    init(server: String, fingerprint: String?) {
        self.server = server
        self.fingerprint = fingerprint
    }

    /// The server's host name exactly as the code has it: "coord.example.com".
    public var serverHost: String { Self.host(of: server) }

    /// The host of a server URL as written: Foundation's URL would turn an
    /// international name into another form. The text itself if it has none.
    public static func host(of url: String) -> String { Authority(url)?.host ?? url }

    /// The port, written or the scheme's default.
    public var port: Int { Authority(server)?.port ?? (isEncrypted ? 443 : 80) }

    /// HTTPS: the app joins no other servers.
    public var isEncrypted: Bool { Authority(server)?.scheme == "https" }

    /// The host name could imitate another: it has characters beyond ASCII
    /// or an IDNA label ("xn--"), as in "аpple.com" with a Cyrillic "а".
    public var hostMayImitate: Bool {
        let h = serverHost.lowercased()
        return !h.allSatisfy(\.isASCII) || h.split(separator: ".").contains { $0.hasPrefix("xn--") }
    }
}

/// The scheme, host and port of a URL, read from its text: Foundation's URL
/// would turn an international host name into another form.
struct Authority {
    var scheme: String
    var host: String
    var port: Int?

    init?(_ url: String) {
        guard let sep = url.range(of: "://") else { return nil }
        scheme = url[..<sep.lowerBound].lowercased()
        var authority = url[sep.upperBound...].prefix { $0 != "/" && $0 != "?" && $0 != "#" }
        if let at = authority.lastIndex(of: "@") {
            authority = authority[authority.index(after: at)...]
        }
        if authority.hasPrefix("["), let close = authority.firstIndex(of: "]") {
            host = String(authority[authority.index(after: authority.startIndex)..<close])
            let after = authority[authority.index(after: close)...]
            port = after.hasPrefix(":") ? Int(after.dropFirst()) : nil
        } else if let colon = authority.lastIndex(of: ":") {
            host = String(authority[..<colon])
            port = Int(authority[authority.index(after: colon)...])
        } else {
            host = String(authority)
        }
    }
}
