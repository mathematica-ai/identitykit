import Foundation

public enum IdentityError: Error, CustomStringConvertible {
    case http(status: Int, body: String)
    case decoding(String)
    case io(String)
    case notConfigured(String)
    /// Credentials were rejected, a token is expired/revoked, or a device
    /// authorization was denied.
    case unauthenticated(String)
    /// The `state` returned on an OAuth callback does not match the one this
    /// client generated — treat as a CSRF attempt and abandon the flow.
    case stateMismatch
    /// The provider returned an `error` on the authorization callback
    /// (e.g. `access_denied` when the user cancelled).
    case callbackDenied(String)

    public var description: String {
        switch self {
        case .http(let status, let body):
            return "Identity HTTP \(status): \(body.prefix(200))"
        case .decoding(let why):
            return "Identity decode failed: \(why)"
        case .io(let why):
            return "Identity store I/O failed: \(why)"
        case .notConfigured(let why):
            return "Identity not configured: \(why)"
        case .unauthenticated(let why):
            return "Identity unauthenticated: \(why)"
        case .stateMismatch:
            return "Identity OAuth state mismatch — possible CSRF, flow abandoned"
        case .callbackDenied(let why):
            return "Identity authorization denied: \(why)"
        }
    }
}
