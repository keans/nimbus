import Foundation
import NetworkExtension
import NimbusAPI
import NimbusCore
import os

/// Runs the nimbus core in a packet tunnel provider (ADR-0047). The app's
/// extension target keeps one and forwards to it:
///
///     final class PacketTunnelProvider: NEPacketTunnelProvider {
///         private lazy var tunnel = NimbusTunnel(provider: self)
///         nonisolated(nonsending) override func startTunnel(options: [String: NSObject]?) async throws {
///             try await tunnel.start(options: StartOptions(providerOptions: options))
///         }
///         override func stopTunnel(with reason: NEProviderStopReason) async {
///             await tunnel.stop()
///         }
///         override func handleAppMessage(_ data: Data) async -> Data? {
///             await tunnel.handleAppMessage(data)
///         }
///     }
///
/// The app passes `StartOptions.providerOptions` to
/// `startVPNTunnel(options:)`. Start failures and a stop of the core are
/// thrown as `TunnelError` (ADR-0048).
public final class NimbusTunnel: @unchecked Sendable {

    private weak var provider: NEPacketTunnelProvider?
    private let stateDirectory: URL
    private let log: Logger
    private let logFile: LogFile?
    private let queue = DispatchQueue(label: "nimbus.core", attributes: .concurrent)

    /// With `logFile`, the core's lines and the extension's own events go
    /// there too, for the app to show (ADR-0054).
    public init(provider: NEPacketTunnelProvider, stateDirectory: URL? = nil, logFile: LogFile? = nil) {
        self.provider = provider
        self.stateDirectory = stateDirectory ?? NimbusTunnel.defaultStateDirectory()
        self.log = Logger(subsystem: Bundle.main.bundleIdentifier ?? "nimbus", category: "core")
        self.logFile = logFile
    }

    /// The extension's own Application Support directory: the core keeps
    /// its key, settings and last map there.
    public static func defaultStateDirectory() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("nimbus", isDirectory: true)
    }

    /// The state of one network (ADR-0050): base itself for nil, the
    /// single network of earlier versions, else base/networks/<id>.
    public static func networkDirectory(base: URL, network: String?) throws -> URL {
        guard let network else { return base }
        guard StartOptions.isNetworkID(network) else {
            throw TunnelError(.startFailed, "invalid network ID \(network)")
        }
        return base.appendingPathComponent("networks", isDirectory: true).appendingPathComponent(network, isDirectory: true)
    }

    /// Deletes the state of the networks the user removed. A network
    /// without state, or with an invalid ID, has nothing to delete. Every
    /// network is tried; those whose state stays are thrown as
    /// `.forgetFailed`, since their keys are still on disk (ADR-0060).
    static func forget(_ networks: [String], base: URL, except keep: String?) throws {
        var failed: [String] = []
        for id in networks where id != keep {
            guard let dir = try? networkDirectory(base: base, network: id) else { continue }
            do {
                try FileManager.default.removeItem(at: dir)
            } catch let error as CocoaError where error.code == .fileNoSuchFile {
                continue
            } catch {
                failed.append("\(id): \(error.localizedDescription)")
            }
        }
        if !failed.isEmpty {
            throw TunnelError(.forgetFailed, "cannot delete the state of removed networks: " + failed.joined(separator: "; "))
        }
    }

    public func start(options: StartOptions) async throws {
        guard let provider else { return }
        logFile?.log("INFO", "extension starting", ["network": options.network ?? "", "core": NimbusTunnel.coreVersion,
                                                    "debug": String(options.debug)])
        do {
            try NimbusTunnel.forget(options.forget, base: stateDirectory, except: options.network)
        } catch let error as TunnelError {
            logError("forget failed", error.message)
            throw error
        }
        let stateDirectory = try NimbusTunnel.networkDirectory(base: stateDirectory, network: options.network)
        try FileManager.default.createDirectory(at: stateDirectory, withIntermediateDirectories: true)
        // Settings without addresses first: they make the system create
        // the utun the core then finds.
        try await provider.setTunnelNetworkSettings(NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1"))
        let json = try options.coreJSON(stateDirectory: stateDirectory)
        // As an integer: the closure below must be Sendable.
        let ctx = Int(bitPattern: Unmanaged.passUnretained(self).toOpaque())
        let failure: TunnelError? = await withCheckedContinuation { cont in
            // nimbus_start blocks until the interface is up: up to 20
            // seconds when the server cannot be reached.
            queue.async {
                var code: Int32 = 0
                // JSONEncoder's output is UTF-8.
                let err = String(decoding: json, as: UTF8.self).withCString { opts in
                    nimbus_start(UnsafeMutablePointer(mutating: opts), -1, applySettings, logLine, UnsafeMutableRawPointer(bitPattern: ctx), &code)
                }
                cont.resume(returning: NimbusTunnel.take(err).map {
                    TunnelError(code == NIMBUS_START_NOT_JOINED ? .notJoined : .startFailed, $0)
                })
            }
        }
        if let failure {
            logError("start failed", failure.message)
            throw failure
        }
        // If the core stops by itself (revoked, removed), stop the tunnel
        // and tell the app why.
        queue.async { [weak self] in
            guard let why = NimbusTunnel.take(nimbus_wait()) else { return }
            self?.logError("core stopped", why)
            self?.provider?.cancelTunnelWithError(TunnelError(.stopped, why))
        }
    }

    /// How long a stop waits for the core: the system ends the extension
    /// once the stop returns, and the menu says "Disconnecting…" until then.
    static let stopWait: TimeInterval = 2

    public func stop() async {
        logFile?.log("INFO", "extension stopping")
        let started = Date()
        let stopped = await NimbusTunnel.within(Self.stopWait, on: queue) { nimbus_stop() }
        let seconds = Date().timeIntervalSince(started)
        if stopped {
            logFile?.log("INFO", String(format: "extension stopped after %.1f seconds", seconds))
        } else {
            // The system ends the process, and with it the core and the
            // tunnel: waiting longer only keeps the Mac "Disconnecting…".
            logFile?.log("WARN", String(format: "the core did not stop within %.0f seconds; the system ends it", seconds))
        }
    }

    /// Runs `work` on `queue`; true if it finished within `seconds`.
    static func within(_ seconds: TimeInterval, on queue: DispatchQueue, _ work: @escaping @Sendable () -> Void) async -> Bool {
        let once = Once()
        return await withCheckedContinuation { cont in
            queue.async {
                work()
                if once.claim() { cont.resume(returning: true) }
            }
            queue.asyncAfter(deadline: .now() + seconds) {
                if once.claim() { cont.resume(returning: false) }
            }
        }
    }

    /// Serves an API request from the app (ADR-0046). It may wait, as a
    /// status long-poll does.
    public func handleAppMessage(_ data: Data) async -> Data {
        await withCheckedContinuation { cont in
            queue.async {
                cont.resume(returning: NimbusTunnel.answer(data))
            }
        }
    }

    /// The core's answer to one request. A request that is not UTF-8, or
    /// holds a NUL byte, which would cut it short as a C string, is
    /// answered with a 400 without reaching the core (ADR-0060).
    static func answer(_ data: Data) -> Data {
        guard let request = String(data: data, encoding: .utf8), !request.utf8.contains(0) else {
            return Data(#"{"status":400,"body":{"error":"the request is not valid UTF-8 text"}}"#.utf8)
        }
        let answer = request.withCString { req in
            NimbusTunnel.take(nimbus_api(UnsafeMutablePointer(mutating: req)))
        }
        return Data((answer ?? "").utf8)
    }

    /// The core's version.
    public static var coreVersion: String { take(nimbus_version()) ?? "" }

    /// Copies and frees a string the core returned.
    static func take(_ p: UnsafeMutablePointer<CChar>?) -> String? {
        guard let p else { return nil }
        defer { nimbus_free(p) }
        return String(cString: p)
    }

    /// Applies settings for the core and waits until they are in effect.
    fileprivate func apply(_ json: String) -> Int32 {
        guard let provider else { return 1 }
        do {
            let settings = try JSONDecoder().decode(NetworkSettings.self, from: Data(json.utf8))
            let ns = try settings.tunnelSettings()
            switch NimbusTunnel.waitForCompletion(timeout: NimbusTunnel.settingsTimeout, { done in
                provider.setTunnelNetworkSettings(ns, completionHandler: done)
            }) {
            case .done:
                return 0
            case .failed(let error):
                logError("network settings refused", error.localizedDescription)
                return 1
            case .timedOut:
                logError("network settings not applied", "the system did not answer within \(NimbusTunnel.settingsTimeout) seconds")
                return 1
            }
        } catch {
            logError("bad network settings from the core", error.localizedDescription)
            return 1
        }
    }

    /// How long apply waits for the system to apply network settings
    /// (ADR-0060). It usually takes well under a second.
    static let settingsTimeout: TimeInterval = 10

    enum Completion {
        case done
        case failed(Error)
        case timedOut
    }

    /// Calls start with a completion handler and waits for it, at most
    /// timeout seconds. Only the first call of the handler counts: one
    /// after the timeout, or a second one, is ignored.
    static func waitForCompletion(timeout: TimeInterval, _ start: (@escaping @Sendable (Error?) -> Void) -> Void) -> Completion {
        let once = CompletionOnce()
        start { once.finish($0) }
        return once.wait(timeout: timeout)
    }

    /// An error, to the system log and the log file.
    private func logError(_ message: String, _ err: String) {
        log.error("\(message, privacy: .public): \(err, privacy: .public)")
        logFile?.log("ERROR", message, ["err": err])
    }

    fileprivate func logCore(_ line: String) {
        log.info("\(line, privacy: .public)")
        logFile?.append(line)
    }
}

// C callbacks from the core's goroutines.
private let applySettings: nimbus_settings_fn = { ctx, json in
    guard let ctx, let json else { return 1 }
    return Unmanaged<NimbusTunnel>.fromOpaque(ctx).takeUnretainedValue().apply(String(cString: json))
}

private let logLine: nimbus_log_fn = { ctx, line in
    guard let ctx, let line else { return }
    Unmanaged<NimbusTunnel>.fromOpaque(ctx).takeUnretainedValue().logCore(String(cString: line))
}

/// The first result of a completion handler, guarded so that a late or
/// repeated call cannot race with the waiter.
private final class CompletionOnce: @unchecked Sendable {
    private let lock = NSLock()
    private let signal = DispatchSemaphore(value: 0)
    private var result: NimbusTunnel.Completion?

    func finish(_ error: Error?) {
        let first: Bool = lock.withLock {
            guard result == nil else { return false }
            result = error.map { .failed($0) } ?? .done
            return true
        }
        if first { signal.signal() }
    }

    func wait(timeout: TimeInterval) -> NimbusTunnel.Completion {
        _ = signal.wait(timeout: .now() + timeout)
        return lock.withLock {
            if let result { return result }
            result = .timedOut // a late call is ignored
            return .timedOut
        }
    }
}

/// Lets exactly one of several callers through.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    func claim() -> Bool {
        lock.withLock {
            defer { done = true }
            return !done
        }
    }
}
