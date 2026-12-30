import Foundation

/// The tunnel's log as a file the app can read (ADR-0054): the extension
/// appends the core's lines and its own, in slog's text format; the app
/// shows them, also after a start that failed. At `maxBytes` the file moves
/// to `<name>.1`, replacing the one before, so it takes at most twice that.
public final class LogFile: @unchecked Sendable {
    public let url: URL
    public let maxBytes: Int
    private let lock = NSLock()

    public init(url: URL, maxBytes: Int = 2 << 20) {
        self.url = url
        self.maxBytes = maxBytes
    }

    /// The Info.plist key both targets name their app group in.
    public static let appGroupKey = "NimbusAppGroup"

    /// The log in an app group's container, which the app and the extension
    /// share: `<container>/Logs/nimbus.log`. nil without the group's
    /// entitlement.
    public static func shared(appGroup: String) -> LogFile? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup).map {
            LogFile(url: $0.appendingPathComponent("Logs", isDirectory: true).appendingPathComponent("nimbus.log"))
        }
    }

    /// The shared log of the app group a bundle's Info.plist names under
    /// `appGroupKey`.
    public static func shared(bundle: Bundle = .main) -> LogFile? {
        (bundle.object(forInfoDictionaryKey: appGroupKey) as? String).flatMap { shared(appGroup: $0) }
    }

    /// The file before the last rotation.
    public var previousURL: URL { url.appendingPathExtension("1") }

    /// Appends one line; a newline is added. Failures are ignored: logging
    /// must never stop the tunnel.
    public func append(_ line: String) {
        lock.lock()
        defer { lock.unlock() }
        // Opened for each line, not kept: the app may clear the file, and a
        // kept handle would write on into the deleted one.
        var fd = open(url.path, O_WRONLY | O_APPEND | O_CREAT, 0o644)
        if fd < 0 {
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            fd = open(url.path, O_WRONLY | O_APPEND | O_CREAT, 0o644)
        }
        guard fd >= 0 else { return }
        var st = stat()
        if fstat(fd, &st) == 0, Int(st.st_size) >= maxBytes {
            close(fd)
            try? FileManager.default.removeItem(at: previousURL)
            try? FileManager.default.moveItem(at: url, to: previousURL)
            fd = open(url.path, O_WRONLY | O_APPEND | O_CREAT, 0o644)
            guard fd >= 0 else { return }
        }
        defer { close(fd) }
        let bytes = Array((line + "\n").utf8)
        _ = bytes.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
    }

    /// Appends a line as slog's text handler writes it, for the extension's
    /// own events: `time=… level=ERROR msg="start failed" err="…"`.
    public func log(_ level: String, _ message: String, _ attrs: KeyValuePairs<String, String> = [:], now: Date = .now) {
        var line = "time=\(Self.timeFormat.string(from: now)) level=\(level) msg=\(Self.quote(message))"
        for (k, v) in attrs {
            line += " \(k)=\(Self.quote(v))"
        }
        append(line)
    }

    /// The last `limit` bytes of the log, the rotated file first, from the
    /// start of a line.
    public func read(limit: Int = 1 << 20) -> String {
        lock.lock()
        defer { lock.unlock() }
        var data = Self.tail(url, limit)
        if data.count < limit {
            data = Self.tail(previousURL, limit - data.count) + data
        }
        if data.count >= limit, let nl = data.firstIndex(of: UInt8(ascii: "\n")) {
            data = data[data.index(after: nl)...]
        }
        return String(decoding: data, as: UTF8.self)
    }

    /// The size and change time of both files: when they are unchanged, so
    /// is the log.
    public var stamp: [Double] {
        [previousURL, url].flatMap { u -> [Double] in
            let a = try? FileManager.default.attributesOfItem(atPath: u.path)
            return [Double(a?[.size] as? Int ?? -1), (a?[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0]
        }
    }

    /// The last `count` bytes of a file.
    private static func tail(_ u: URL, _ count: Int) -> Data {
        guard count > 0, let h = try? FileHandle(forReadingFrom: u) else { return Data() }
        defer { try? h.close() }
        let end = (try? h.seekToEnd()) ?? 0
        try? h.seek(toOffset: end > UInt64(count) ? end - UInt64(count) : 0)
        return (try? h.readToEnd()) ?? Data()
    }

    /// Deletes the log.
    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        try? FileManager.default.removeItem(at: url)
        try? FileManager.default.removeItem(at: previousURL)
    }

    /// slog quotes values with spaces, quotes or '='; so does this.
    static func quote(_ s: String) -> String {
        if !s.isEmpty && !s.contains(where: { $0 == " " || $0 == "\"" || $0 == "=" || $0.isNewline }) {
            return s
        }
        let escaped = s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
        return "\"\(escaped)\""
    }

    /// One key=value pair of a log line.
    public struct Field: Equatable, Sendable {
        public var key: String
        public var value: String

        public init(key: String, value: String) {
            self.key = key
            self.value = value
        }
    }

    /// The key=value pairs of a line in slog's text format, unquoted: the
    /// reverse of `log`.
    public static func fields(_ s: String) -> [Field] {
        var out: [Field] = []
        var i = s.startIndex
        while i < s.endIndex {
            while i < s.endIndex, s[i] == " " { i = s.index(after: i) }
            guard let eq = s[i...].firstIndex(of: "="), !s[i..<eq].contains(" ") else { break }
            let key = String(s[i..<eq])
            i = s.index(after: eq)
            var value = ""
            if i < s.endIndex, s[i] == "\"" {
                i = s.index(after: i)
                while i < s.endIndex, s[i] != "\"" {
                    if s[i] == "\\", s.index(after: i) < s.endIndex {
                        i = s.index(after: i)
                        value.append(s[i] == "n" ? "\n" : s[i])
                    } else {
                        value.append(s[i])
                    }
                    i = s.index(after: i)
                }
                if i < s.endIndex { i = s.index(after: i) }
            } else {
                let end = s[i...].firstIndex(of: " ") ?? s.endIndex
                value = String(s[i..<end])
                i = end
            }
            out.append(Field(key: key, value: value))
        }
        return out
    }

    /// RFC 3339 with milliseconds, as slog writes it.
    static var timeFormat: ISO8601DateFormatter { rfc3339Fraction }
}

/// One finding of the connection check (doctor.Check in Go).
public struct DoctorCheck: Codable, Sendable, Equatable, Identifiable {
    public enum Result: String, Codable, Sendable {
        case ok, warn
        case fail = "FAIL"
    }

    public var name: String
    public var status: Result
    public var detail: String
    public var hint: String?

    public var id: String { name }

    public init(name: String, status: Result, detail: String, hint: String? = nil) {
        self.name = name
        self.status = status
        self.detail = detail
        self.hint = hint
    }
}
