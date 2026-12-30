import Foundation
import NetworkExtension

/// One API call: what the agent's HTTP API takes (ADR-0046), carried in a
/// provider message to the Network Extension (ADR-0047).
public struct APIRequest: Sendable, Equatable {
    public var method: String
    public var path: String
    /// A JSON body.
    public var body: Data?

    public init(method: String, path: String, body: Data? = nil) {
        self.method = method
        self.path = path
        self.body = body
    }

    /// The envelope the core's `nimbus_api` reads.
    public func encoded() throws -> Data {
        var obj: [String: Any] = ["method": method, "path": path]
        if let body {
            obj["body"] = try JSONSerialization.jsonObject(with: body, options: [.fragmentsAllowed])
        }
        return try JSONSerialization.data(withJSONObject: obj)
    }
}

/// The answer to an APIRequest.
public struct APIResponse: Sendable, Equatable {
    public var status: Int
    public var body: Data?

    public init(status: Int, body: Data?) {
        self.status = status
        self.body = body
    }

    /// Decodes the envelope `nimbus_api` returns.
    public static func decode(_ data: Data) throws -> APIResponse {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let status = obj["status"] as? Int else {
            throw APIError(status: 0, message: "malformed response from the tunnel")
        }
        var body: Data?
        if let b = obj["body"] {
            body = try JSONSerialization.data(withJSONObject: b, options: [.fragmentsAllowed])
        }
        return APIResponse(status: status, body: body)
    }
}

/// Carries requests to the agent.
public protocol Transport: Sendable {
    func roundTrip(_ request: APIRequest) async throws -> APIResponse
}

/// The agent's local API.
public struct NimbusClient: Sendable {
    public let transport: Transport

    public init(transport: Transport) {
        self.transport = transport
    }

    public func version() async throws -> VersionInfo {
        try await call(APIRequest(method: "GET", path: "/v1/version"))
    }

    /// The status; with `since`, waits up to `wait` for a revision past it.
    public func status(since revision: UInt64? = nil, wait: Duration = .seconds(25)) async throws -> Status {
        var path = "/v1/status"
        if let revision {
            path += "?since=\(revision)&wait=\(Int(wait.components.seconds))s"
        }
        return try await call(APIRequest(method: "GET", path: path))
    }

    /// Chooses the exit node by host name, nil for none.
    public func setExitNode(_ name: String?) async throws {
        let body = try JSONSerialization.data(withJSONObject: ["node": name ?? ""])
        _ = try await raw(APIRequest(method: "PUT", path: "/v1/exit-node", body: body))
    }

    func call<T: Decodable>(_ request: APIRequest) async throws -> T {
        let r = try await raw(request)
        guard let body = r.body else {
            throw APIError(status: r.status, message: "empty answer")
        }
        return try JSONDecoder.nimbus.decode(T.self, from: body)
    }

    func raw(_ request: APIRequest) async throws -> APIResponse {
        let r = try await transport.roundTrip(request)
        guard (200..<300).contains(r.status) else {
            var message = "the agent answered \(r.status)"
            if let body = r.body,
               let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
               let e = obj["error"] as? String {
                message = e
            }
            throw APIError(status: r.status, message: message)
        }
        return r
    }
}

/// Sends requests to the app's own packet tunnel provider. The tunnel must
/// be running.
public struct ProviderMessageTransport: Transport, @unchecked Sendable {
    let session: NETunnelProviderSession

    public init(session: NETunnelProviderSession) {
        self.session = session
    }

    public func roundTrip(_ request: APIRequest) async throws -> APIResponse {
        let data = try request.encoded()
        let session = self.session
        let answer: Data? = try await withCheckedThrowingContinuation { cont in
            do {
                try session.sendProviderMessage(data) { cont.resume(returning: $0) }
            } catch {
                cont.resume(throwing: error)
            }
        }
        guard let answer else {
            throw APIError(status: 0, message: "the tunnel did not answer; is it running?")
        }
        return try APIResponse.decode(answer)
    }
}
