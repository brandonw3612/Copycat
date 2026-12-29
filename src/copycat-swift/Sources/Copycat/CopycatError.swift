import Foundation

public enum CopycatError: Error, LocalizedError, Sendable, Equatable {
    case startFailed
    case startFailedDetail(String)
    case helperNotFound
    case invalidPayload
    case decodingFailed(String)
    case certificateNotFound(URL)
    case trustCertificateFailed(String)
    case systemProxyFailed(String)
    case commandFailed(String)
    case sidecarTerminated(Int32, String?)

    public var errorDescription: String? {
        switch self {
        case .startFailed:
            return "Failed to start Copycat sidecar proxy or setup CA certificate."
        case .startFailedDetail(let detail):
            return "Failed to start Copycat sidecar proxy: \(detail)"
        case .helperNotFound:
            return "Copycat sidecar executable could not be located inside CopycatHelper.framework."
        case .invalidPayload:
            return "Received an empty or invalid UTF-8 payload from Copycat sidecar."
        case .decodingFailed(let detail):
            return "Failed to decode captured headers JSON: \(detail)"
        case .certificateNotFound(let url):
            return "CA certificate file not found at \(url.path)."
        case .trustCertificateFailed(let detail):
            return "Failed to trust root certificate: \(detail)"
        case .systemProxyFailed(let detail):
            return "Failed to configure system proxy: \(detail)"
        case .commandFailed(let detail):
            return "Copycat sidecar command failed: \(detail)"
        case .sidecarTerminated(let status, let stderr):
            if let stderr, !stderr.isEmpty {
                return "Copycat sidecar exited unexpectedly (status \(status)): \(stderr)"
            }
            return "Copycat sidecar exited unexpectedly (status \(status))."
        }
    }
}
