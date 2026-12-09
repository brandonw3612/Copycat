import Foundation

public enum CopycatError: Error, LocalizedError, Sendable, Equatable {
    case startFailed
    case invalidPayload
    case decodingFailed(String)
    case certificateNotFound(URL)
    case trustCertificateFailed(String)

    public var errorDescription: String? {
        switch self {
        case .startFailed:
            return "Failed to start Go proxy or setup CA certificate."
        case .invalidPayload:
            return "Received an empty or invalid UTF-8 payload from CopycatCore."
        case .decodingFailed(let detail):
            return "Failed to decode captured headers JSON: \(detail)"
        case .certificateNotFound(let url):
            return "CA certificate file not found at \(url.path)."
        case .trustCertificateFailed(let detail):
            return "Failed to trust root certificate: \(detail)"
        }
    }
}
