import Foundation

/// **Unverified** decode of a JWT's payload — for reading expiry, subject,
/// and display claims on-device. Signature verification stays server-side
/// (JWKS); never make an authorization decision from these claims alone.
public struct JWTClaims: Sendable, Equatable {
    public let subject: String?
    public let issuer: String?
    public let audience: [String]
    public let expiresAt: Date?
    public let issuedAt: Date?
    public let email: String?
    /// `cognito:groups` (federation grammar — parse with ``AccessScope``).
    public let groups: [String]
    /// `token_use` when present (`access` | `id` on Cognito tokens).
    public let tokenUse: String?
    /// Every claim, string-coerced (arrays joined with `,`).
    public let raw: [String: String]

    /// `nil` when `token` is not a decodable JWT.
    public init?(unverified token: String) {
        let segments = token.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count == 3,
              let payload = Data(base64URLEncoded: String(segments[1])),
              let object = try? JSONSerialization.jsonObject(with: payload),
              let claims = object as? [String: Any]
        else { return nil }

        subject = claims["sub"] as? String
        issuer = claims["iss"] as? String
        if let one = claims["aud"] as? String {
            audience = [one]
        } else {
            audience = claims["aud"] as? [String] ?? []
        }
        expiresAt = (claims["exp"] as? NSNumber).map { Date(timeIntervalSince1970: $0.doubleValue) }
        issuedAt = (claims["iat"] as? NSNumber).map { Date(timeIntervalSince1970: $0.doubleValue) }
        email = claims["email"] as? String
        groups = claims["cognito:groups"] as? [String] ?? []
        tokenUse = claims["token_use"] as? String

        var coerced: [String: String] = [:]
        for (key, value) in claims {
            switch value {
            case let string as String: coerced[key] = string
            case let number as NSNumber: coerced[key] = number.stringValue
            case let list as [String]: coerced[key] = list.joined(separator: ",")
            default: break
            }
        }
        raw = coerced
    }

    /// `true` once within `leeway` seconds of expiry (30 s default, matching
    /// the server's accepted clock skew). `false` when `exp` is absent.
    public func isExpired(leeway: TimeInterval = 30, now: Date = Date()) -> Bool {
        guard let expiresAt else { return false }
        return now.addingTimeInterval(leeway) >= expiresAt
    }
}

// MARK: - base64url

extension Data {
    init?(base64URLEncoded string: String) {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64.append("=") }
        self.init(base64Encoded: base64)
    }

    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
