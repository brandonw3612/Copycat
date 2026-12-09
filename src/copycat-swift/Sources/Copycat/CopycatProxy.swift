import Foundation
import CopycatCore

private final class ActiveProxyRegistry: @unchecked Sendable {
    static let shared = ActiveProxyRegistry()

    private let lock = NSLock()
    private weak var proxy: CopycatProxy?

    func set(_ proxy: CopycatProxy?) {
        lock.lock()
        self.proxy = proxy
        lock.unlock()
    }

    func get() -> CopycatProxy? {
        lock.lock()
        let current = proxy
        lock.unlock()
        return current
    }

    func clearIfMatching(_ target: CopycatProxy) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if proxy === target {
            proxy = nil
            return true
        }
        return false
    }
}

private func copycatNativeCallback(_ jsonPtr: UnsafePointer<CChar>) {
    let rawJSON = String(cString: jsonPtr)
    guard !rawJSON.isEmpty, let proxy = ActiveProxyRegistry.shared.get() else {
        return
    }
    proxy.handleNativePayload(rawJSON)
}

public final class CopycatProxy: @unchecked Sendable {
    public let certificateDirectory: URL

    public var caCertificateURL: URL {
        certificateDirectory.appendingPathComponent("copycat_ca.crt")
    }

    public var caPrivateKeyURL: URL {
        certificateDirectory.appendingPathComponent("copycat_ca.key")
    }

    private let lock = NSLock()
    private var _isRunning = false
    private var _port: Int?
    private var _onHeadersCaptured: (@Sendable (CapturedHeaders) -> Void)?
    private var _onError: (@Sendable (Error) -> Void)?
    private var streamContinuations: [UUID: AsyncStream<CapturedHeaders>.Continuation] = [:]

    public var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isRunning
    }

    public var port: Int? {
        lock.lock()
        defer { lock.unlock() }
        return _port
    }

    public var onHeadersCaptured: (@Sendable (CapturedHeaders) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _onHeadersCaptured
        }
        set {
            lock.lock()
            _onHeadersCaptured = newValue
            lock.unlock()
        }
    }

    public var onError: (@Sendable (Error) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _onError
        }
        set {
            lock.lock()
            _onError = newValue
            lock.unlock()
        }
    }

    public init(certificateDirectory: URL? = nil) {
        if let certificateDirectory {
            self.certificateDirectory = certificateDirectory
        } else if let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first {
            self.certificateDirectory = appSupport
                .appendingPathComponent("ProjectCirrus", isDirectory: true)
                .appendingPathComponent("Copycat", isDirectory: true)
        } else {
            self.certificateDirectory = FileManager.default.temporaryDirectory
                .appendingPathComponent("ProjectCirrus", isDirectory: true)
                .appendingPathComponent("Copycat", isDirectory: true)
        }
    }

    deinit {
        stop()
    }

    @discardableResult
    public func start(preferredPort: Int = 3612, autoTrustCertificate: Bool = false) throws -> Int {
        try FileManager.default.createDirectory(
            at: certificateDirectory,
            withIntermediateDirectories: true
        )

        ActiveProxyRegistry.shared.set(self)
        RegisterCallback(copycatNativeCallback)

        let actualPort = certificateDirectory.path.withCString { cPath in
            StartProxy(Int32(preferredPort), cPath)
        }

        guard actualPort != -1 else {
            RegisterCallback(nil)
            _ = ActiveProxyRegistry.shared.clearIfMatching(self)
            throw CopycatError.startFailed
        }

        let resolvedPort = Int(actualPort)
        lock.lock()
        _isRunning = true
        _port = resolvedPort
        lock.unlock()

        if autoTrustCertificate {
            try trustRootCertificate()
        }

        return resolvedPort
    }

    public func stop() {
        let shouldStopNative: Bool
        lock.lock()
        shouldStopNative = _isRunning
        _isRunning = false
        _port = nil
        let continuations = Array(streamContinuations.values)
        streamContinuations.removeAll()
        lock.unlock()

        if shouldStopNative {
            StopProxy()
            RegisterCallback(nil)
            _ = ActiveProxyRegistry.shared.clearIfMatching(self)
        }

        for continuation in continuations {
            continuation.finish()
        }
    }

    public func terminate() {
        stop()
    }

    public func makeCapturedHeadersStream() -> AsyncStream<CapturedHeaders> {
        let id = UUID()
        return AsyncStream { continuation in
            lock.lock()
            streamContinuations[id] = continuation
            lock.unlock()

            continuation.onTermination = { [weak self] _ in
                self?.removeStreamContinuation(id)
            }
        }
    }

    public func trustRootCertificate() throws {
        guard FileManager.default.fileExists(atPath: caCertificateURL.path) else {
            throw CopycatError.certificateNotFound(caCertificateURL)
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/security")

        var arguments = ["add-trusted-cert", "-r", "trustRoot"]
        let loginKeychain = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Keychains/login.keychain-db")
        if FileManager.default.fileExists(atPath: loginKeychain.path) {
            arguments += ["-k", loginKeychain.path]
        }
        arguments.append(caCertificateURL.path)
        process.arguments = arguments

        let stderrPipe = Pipe()
        process.standardError = stderrPipe
        process.standardOutput = Pipe()

        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            throw CopycatError.trustCertificateFailed(error.localizedDescription)
        }

        guard process.terminationStatus == 0 else {
            let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            let errMessage = String(data: errData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            throw CopycatError.trustCertificateFailed(
                errMessage?.isEmpty == false ? errMessage! : "security exited with status \(process.terminationStatus)"
            )
        }
    }

    fileprivate func handleNativePayload(_ rawJSON: String) {
        do {
            let captured = try CapturedHeaders(rawJSON: rawJSON)
            lock.lock()
            let callback = _onHeadersCaptured
            let continuations = Array(streamContinuations.values)
            lock.unlock()

            callback?(captured)
            for continuation in continuations {
                continuation.yield(captured)
            }
        } catch {
            lock.lock()
            let errorHandler = _onError
            lock.unlock()
            errorHandler?(error)
        }
    }

    private func removeStreamContinuation(_ id: UUID) {
        lock.lock()
        streamContinuations.removeValue(forKey: id)
        lock.unlock()
    }
}
