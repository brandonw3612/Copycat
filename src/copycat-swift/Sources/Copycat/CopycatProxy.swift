import CopycatHelper
import Darwin
import Foundation

private enum CopycatHelperLocator {
    static func resolveExecutableURL(override: URL?) -> URL? {
        if let override {
            return FileManager.default.isExecutableFile(atPath: override.path) ? override : nil
        }

        if let envPath = ProcessInfo.processInfo.environment["COPYCAT_BINARY_PATH"], !envPath.isEmpty {
            let envURL = URL(fileURLWithPath: envPath)
            if FileManager.default.isExecutableFile(atPath: envURL.path) {
                return envURL
            }
        }

        // Invoke the C stub anchor symbol so the linker preserves CopycatHelper.framework
        // and we can locate Versions/A/Helpers/copycat via dladdr at runtime.
        copycat_helper_anchor()

        var info = Dl_info()
        let symbol: @convention(c) () -> Void = copycat_helper_anchor
        let pointer = unsafeBitCast(symbol, to: UnsafeRawPointer.self)
        guard dladdr(pointer, &info) != 0, let cPath = info.dli_fname else {
            return nil
        }

        let dylibURL = URL(fileURLWithPath: String(cString: cPath)).resolvingSymlinksInPath()
        let helperURL = dylibURL
            .deletingLastPathComponent()
            .appendingPathComponent("Helpers", isDirectory: true)
            .appendingPathComponent("copycat")

        if FileManager.default.isExecutableFile(atPath: helperURL.path) {
            return helperURL
        }
        return nil
    }
}

private struct SidecarEvent: Decodable {
    let type: String
    let id: String?
    let host: String?
    let port: Int?
    let certPath: String?
    let certTrusted: Bool?
    let alreadyTrusted: Bool?
    let systemProxy: Bool?
    let code: String?
    let message: String?
    let reason: String?
}

private struct SidecarCommand: Encodable {
    let id: String?
    let cmd: String
}

private struct TrustCAOutput: Decodable {
    let certPath: String?
    let trusted: Bool
    let alreadyTrusted: Bool?
}

private struct RestoreProxyOutput: Decodable {
    let backupPath: String?
    let restored: Bool
}

private final class PendingWaiter: @unchecked Sendable {
    let semaphore = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var _result: Result<SidecarEvent, Error>?

    func resolve(_ result: Result<SidecarEvent, Error>) {
        lock.lock()
        guard _result == nil else {
            lock.unlock()
            return
        }
        _result = result
        lock.unlock()
        semaphore.signal()
    }

    func wait(timeout: DispatchTime) -> Result<SidecarEvent, Error>? {
        _ = semaphore.wait(timeout: timeout)
        lock.lock()
        defer { lock.unlock() }
        return _result
    }
}

public final class CopycatProxy: @unchecked Sendable {
    public let certificateDirectory: URL
    private let executableOverrideURL: URL?

    public var caCertificateURL: URL {
        certificateDirectory.appendingPathComponent("copycat_ca.crt")
    }

    public var caPrivateKeyURL: URL {
        certificateDirectory.appendingPathComponent("copycat_ca.key")
    }

    private let lock = NSLock()
    private let ioQueue = DispatchQueue(label: "com.projectcirrus.copycat.sidecar.io", qos: .userInitiated)
    private var _isRunning = false
    private var _port: Int?
    private var _isCertificateTrusted = false
    private var _isSystemProxyEnabled = false
    private var _onHeadersCaptured: (@Sendable (CapturedHeaders) -> Void)?
    private var _onError: (@Sendable (Error) -> Void)?
    private var streamContinuations: [UUID: AsyncStream<CapturedHeaders>.Continuation] = [:]

    private var process: Process?
    private var stdinHandle: FileHandle?
    private var stderrBuffer = Data()
    private var startupWaiter: PendingWaiter?
    private var startupTrustError: String?
    private var pendingCommands: [String: PendingWaiter] = [:]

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

    public var isCertificateTrusted: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isCertificateTrusted
    }

    public var isSystemProxyEnabled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isSystemProxyEnabled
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

    public init(certificateDirectory: URL? = nil, executableURL: URL? = nil) {
        self.executableOverrideURL = executableURL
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

    /// Resolves the path to the embedded `copycat` sidecar executable.
    public func resolveExecutableURL() throws -> URL {
        guard let url = CopycatHelperLocator.resolveExecutableURL(override: executableOverrideURL) else {
            throw CopycatError.helperNotFound
        }
        return url
    }

    @discardableResult
    public func start(
        preferredPort: Int = 3612,
        autoTrustCertificate: Bool = false,
        enableSystemProxy: Bool = false,
        mitmDomains: [String]? = nil,
        mitmAll: Bool = false,
        allowAnonymous: Bool = false
    ) throws -> Int {
        if isRunning, let existingPort = port {
            return existingPort
        }

        try FileManager.default.createDirectory(
            at: certificateDirectory,
            withIntermediateDirectories: true
        )

        let helperURL = try resolveExecutableURL()

        var arguments = [
            "serve",
            "--port", String(preferredPort),
            "--cert-dir", certificateDirectory.path,
        ]
        if autoTrustCertificate {
            arguments.append("--auto-trust")
        }
        if enableSystemProxy {
            arguments.append("--system-proxy")
        }
        if let mitmDomains, !mitmDomains.isEmpty {
            arguments += ["--mitm-domains", mitmDomains.joined(separator: ",")]
        }
        if mitmAll {
            arguments.append("--mitm-all")
        }
        if allowAnonymous {
            arguments.append("--allow-anonymous")
        }

        let proc = Process()
        proc.executableURL = helperURL
        proc.arguments = arguments

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        let readyWaiter = PendingWaiter()

        lock.lock()
        self.process = proc
        self.stdinHandle = stdinPipe.fileHandleForWriting
        self.stderrBuffer = Data()
        self.startupWaiter = readyWaiter
        self.startupTrustError = nil
        lock.unlock()

        proc.terminationHandler = { [weak self] terminatedProcess in
            self?.handleProcessTermination(terminatedProcess)
        }

        do {
            try proc.run()
        } catch {
            cleanupProcessState(finishStreams: false)
            throw CopycatError.startFailedDetail(error.localizedDescription)
        }

        startReadingStderr(stderrPipe.fileHandleForReading)
        startReadingStdout(stdoutPipe.fileHandleForReading)

        // Allow ample time when autoTrustCertificate triggers an interactive Keychain prompt.
        let timeoutSeconds: Double = autoTrustCertificate ? 120 : 15
        guard let startupResult = readyWaiter.wait(timeout: .now() + timeoutSeconds) else {
            stop()
            throw CopycatError.startFailedDetail("Timed out waiting for sidecar ready event.")
        }

        switch startupResult {
        case .failure(let error):
            stop()
            throw error
        case .success(let readyEvent):
            guard let resolvedPort = readyEvent.port, resolvedPort > 0 else {
                stop()
                throw CopycatError.startFailed
            }

            lock.lock()
            let trustFailure = startupTrustError
            startupTrustError = nil
            _isRunning = true
            _port = resolvedPort
            _isCertificateTrusted = readyEvent.certTrusted ?? false
            _isSystemProxyEnabled = readyEvent.systemProxy ?? false
            lock.unlock()

            if autoTrustCertificate, let trustFailure {
                throw CopycatError.trustCertificateFailed(trustFailure)
            }

            return resolvedPort
        }
    }

    public func stop() {
        lock.lock()
        let proc = process
        let stdin = stdinHandle
        process = nil
        stdinHandle = nil
        _isRunning = false
        _port = nil
        _isSystemProxyEnabled = false
        let continuations = Array(streamContinuations.values)
        streamContinuations.removeAll()
        let waiters = Array(pendingCommands.values)
        pendingCommands.removeAll()
        let readyWaiter = startupWaiter
        startupWaiter = nil
        lock.unlock()

        readyWaiter?.resolve(.failure(CopycatError.startFailed))
        for waiter in waiters {
            waiter.resolve(.failure(CopycatError.commandFailed("Sidecar stopped before command completed.")))
        }

        if let stdin {
            if let stopData = "{\"cmd\":\"stop\"}\n".data(using: .utf8) {
                try? stdin.write(contentsOf: stopData)
            }
            try? stdin.close()
        }

        if let proc, proc.isRunning {
            let deadline = Date().addingTimeInterval(3.0)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.02)
            }
            if proc.isRunning {
                proc.terminate()
            }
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

    /// Requests the Go sidecar to install the Copycat root CA into the macOS login keychain.
    public func trustRootCertificate() throws {
        if isRunning {
            let event = try sendCommandAndWait(cmd: "trust_ca", timeoutSeconds: 120)
            lock.lock()
            _isCertificateTrusted = event.certTrusted ?? true
            lock.unlock()
            return
        }

        let output = try runOneShotCLI(arguments: [
            "trust-ca",
            "--cert-dir", certificateDirectory.path,
            "--json",
        ])
        if let parsed = try? JSONDecoder().decode(TrustCAOutput.self, from: output) {
            lock.lock()
            _isCertificateTrusted = parsed.trusted
            lock.unlock()
        }
    }

    /// Queries the Go sidecar whether the Copycat root CA is currently trusted by macOS.
    public func checkCertificateTrust() throws -> Bool {
        let output = try runOneShotCLI(arguments: [
            "trust-ca",
            "--cert-dir", certificateDirectory.path,
            "--check-only",
            "--json",
        ])
        let parsed = try JSONDecoder().decode(TrustCAOutput.self, from: output)
        lock.lock()
        _isCertificateTrusted = parsed.trusted
        lock.unlock()
        return parsed.trusted
    }

    /// Dynamically enables or disables OS system proxy configuration while the sidecar is running.
    public func setSystemProxyEnabled(_ enabled: Bool) throws {
        guard isRunning else {
            throw CopycatError.systemProxyFailed("Proxy sidecar is not running.")
        }
        let cmd = enabled ? "enable_system_proxy" : "disable_system_proxy"
        let event = try sendCommandAndWait(cmd: cmd, timeoutSeconds: 15)
        lock.lock()
        _isSystemProxyEnabled = event.systemProxy ?? enabled
        lock.unlock()
    }

    /// Restores any saved system proxy backup snapshot left by a previous unclean exit.
    @discardableResult
    public func restoreSystemProxy() throws -> Bool {
        let output = try runOneShotCLI(arguments: [
            "restore-proxy",
            "--cert-dir", certificateDirectory.path,
            "--json",
        ])
        let parsed = try JSONDecoder().decode(RestoreProxyOutput.self, from: output)
        return parsed.restored
    }

    /// Clears the sidecar deduplication cache so identical subsequent requests are emitted again.
    public func resetCaptureCache() {
        _ = try? writeCommand(SidecarCommand(id: nil, cmd: "reset"))
    }

    // MARK: - Internal Sidecar I/O

    private func sendCommandAndWait(cmd: String, timeoutSeconds: Double) throws -> SidecarEvent {
        let id = UUID().uuidString
        let waiter = PendingWaiter()

        lock.lock()
        pendingCommands[id] = waiter
        lock.unlock()

        do {
            try writeCommand(SidecarCommand(id: id, cmd: cmd))
        } catch {
            lock.lock()
            pendingCommands.removeValue(forKey: id)
            lock.unlock()
            throw error
        }

        guard let result = waiter.wait(timeout: .now() + timeoutSeconds) else {
            lock.lock()
            pendingCommands.removeValue(forKey: id)
            lock.unlock()
            throw CopycatError.commandFailed("Timed out waiting for sidecar response to \(cmd).")
        }

        switch result {
        case .success(let event):
            return event
        case .failure(let error):
            throw error
        }
    }

    private func writeCommand(_ command: SidecarCommand) throws {
        var data = try JSONEncoder().encode(command)
        data.append(0x0A)

        lock.lock()
        let stdin = stdinHandle
        lock.unlock()

        guard let stdin else {
            throw CopycatError.commandFailed("Sidecar stdin is closed.")
        }
        try stdin.write(contentsOf: data)
    }

    private func runOneShotCLI(arguments: [String]) throws -> Data {
        let helperURL = try resolveExecutableURL()
        let proc = Process()
        proc.executableURL = helperURL
        proc.arguments = arguments

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            throw CopycatError.commandFailed(error.localizedDescription)
        }

        let outData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()

        guard proc.terminationStatus == 0 else {
            let errText = String(data: errData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? "exit status \(proc.terminationStatus)"
            if arguments.first == "trust-ca" {
                throw CopycatError.trustCertificateFailed(errText)
            }
            if arguments.first == "restore-proxy" {
                throw CopycatError.systemProxyFailed(errText)
            }
            throw CopycatError.commandFailed(errText)
        }

        return outData
    }

    private func startReadingStderr(_ handle: FileHandle) {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let fd = handle.fileDescriptor
            var rawBuf = [UInt8](repeating: 0, count: 4096)
            while true {
                let count = Darwin.read(fd, &rawBuf, rawBuf.count)
                if count > 0 {
                    let chunk = Data(rawBuf.prefix(count))
                    self?.lock.lock()
                    self?.stderrBuffer.append(chunk)
                    self?.lock.unlock()
                } else if count == 0 {
                    break
                } else if errno == EINTR {
                    continue
                } else {
                    break
                }
            }
            try? handle.close()
        }
    }

    private func startReadingStdout(_ handle: FileHandle) {
        ioQueue.async { [weak self] in
            let fd = handle.fileDescriptor
            var rawBuf = [UInt8](repeating: 0, count: 4096)
            var buffer = Data()
            while true {
                let count = Darwin.read(fd, &rawBuf, rawBuf.count)
                if count > 0 {
                    buffer.append(contentsOf: rawBuf.prefix(count))
                    while let newlineIndex = buffer.firstIndex(of: 0x0A) {
                        let lineData = buffer[..<newlineIndex]
                        buffer.removeSubrange(...newlineIndex)
                        self?.handleStdoutLine(Data(lineData))
                    }
                } else if count == 0 {
                    break
                } else if errno == EINTR {
                    continue
                } else {
                    break
                }
            }
            if !buffer.isEmpty {
                self?.handleStdoutLine(buffer)
            }
            try? handle.close()
        }
    }

    private func handleStdoutLine(_ lineData: Data) {
        guard let line = String(data: lineData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
            !line.isEmpty,
            let trimmedData = line.data(using: .utf8)
        else {
            return
        }

        guard let event = try? JSONDecoder().decode(SidecarEvent.self, from: trimmedData) else {
            return
        }

        switch event.type {
        case "ready":
            lock.lock()
            let waiter = startupWaiter
            startupWaiter = nil
            lock.unlock()
            waiter?.resolve(.success(event))

        case "headers":
            guard let rawPayloadJSON = Self.extractRawDataJSON(from: trimmedData) else {
                emitError(CopycatError.invalidPayload)
                return
            }
            handleCapturedPayload(rawPayloadJSON)

        case "trust_result", "system_proxy_result":
            if let id = event.id {
                lock.lock()
                let waiter = pendingCommands.removeValue(forKey: id)
                if event.type == "trust_result", let trusted = event.certTrusted {
                    _isCertificateTrusted = trusted
                }
                if event.type == "system_proxy_result", let sp = event.systemProxy {
                    _isSystemProxyEnabled = sp
                }
                lock.unlock()
                waiter?.resolve(.success(event))
            }

        case "error":
            let message = event.message ?? "Unknown sidecar error"
            let mappedError = Self.mapSidecarError(code: event.code, message: message)

            if let id = event.id, !id.isEmpty {
                lock.lock()
                let waiter = pendingCommands.removeValue(forKey: id)
                lock.unlock()
                if let waiter {
                    waiter.resolve(.failure(mappedError))
                    return
                }
            }

            lock.lock()
            let pendingStartup = startupWaiter
            if pendingStartup != nil {
                if event.code == "trust_failed" {
                    startupTrustError = message
                    lock.unlock()
                    return
                }
                startupWaiter = nil
                lock.unlock()
                pendingStartup?.resolve(.failure(mappedError))
                return
            }
            lock.unlock()

            emitError(mappedError)

        case "stopped":
            break

        default:
            break
        }
    }

    private func handleProcessTermination(_ terminated: Process) {
        lock.lock()
        let wasActiveProcess = (process === terminated)
        let errText = String(data: stderrBuffer, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let readyWaiter = startupWaiter
        startupWaiter = nil
        let waiters = Array(pendingCommands.values)
        pendingCommands.removeAll()
        let wasRunning = _isRunning
        if wasActiveProcess {
            process = nil
            stdinHandle = nil
            _isRunning = false
            _port = nil
            _isSystemProxyEnabled = false
        }
        lock.unlock()

        let termError = CopycatError.sidecarTerminated(terminated.terminationStatus, errText)
        readyWaiter?.resolve(.failure(termError))
        for waiter in waiters {
            waiter.resolve(.failure(termError))
        }

        if wasActiveProcess && wasRunning && terminated.terminationStatus != 0 {
            emitError(termError)
        }
    }

    private func handleCapturedPayload(_ rawJSON: String) {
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
            emitError(error)
        }
    }

    private func emitError(_ error: Error) {
        lock.lock()
        let handler = _onError
        lock.unlock()
        handler?(error)
    }

    private func cleanupProcessState(finishStreams: Bool) {
        lock.lock()
        process = nil
        stdinHandle = nil
        _isRunning = false
        _port = nil
        _isSystemProxyEnabled = false
        startupWaiter = nil
        let continuations = finishStreams ? Array(streamContinuations.values) : []
        if finishStreams {
            streamContinuations.removeAll()
        }
        lock.unlock()

        for continuation in continuations {
            continuation.finish()
        }
    }

    private func removeStreamContinuation(_ id: UUID) {
        lock.lock()
        streamContinuations.removeValue(forKey: id)
        lock.unlock()
    }

    private static func mapSidecarError(code: String?, message: String) -> CopycatError {
        switch code {
        case "trust_failed":
            return .trustCertificateFailed(message)
        case "system_proxy_failed", "system_proxy_restore_failed":
            return .systemProxyFailed(message)
        case "ca_setup_failed", "proxy_start_failed":
            return .startFailedDetail(message)
        default:
            return .commandFailed(message)
        }
    }

    /// Extracts the `data` JSON object from a sidecar `headers` event line as a serialized JSON string.
    private static func extractRawDataJSON(from eventData: Data) -> String? {
        guard let obj = try? JSONSerialization.jsonObject(with: eventData) as? [String: Any],
              let payloadObj = obj["data"],
              JSONSerialization.isValidJSONObject(payloadObj),
              let payloadData = try? JSONSerialization.data(withJSONObject: payloadObj, options: [.sortedKeys]),
              let raw = String(data: payloadData, encoding: .utf8)
        else {
            return nil
        }
        return raw
    }
}
