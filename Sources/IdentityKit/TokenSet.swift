import Foundation

/// The bearer credentials a sign-in yields: access token (1 h typical),
/// optional OIDC id token, optional refresh token (30 d typical).
///
/// Refresh responses commonly omit the refresh token — the client keeps the
/// original. Use ``merging(_:)`` so a refresh never drops it.
public struct TokenSet: Codable, Sendable, Equatable {
    public var accessToken: String
    public var idToken: String?
    public var refreshToken: String?
    public var tokenType: String
    /// Absolute expiry computed from the wire `expires_in` at decode time.
    public var expiresAt: Date?

    public init(
        accessToken: String,
        idToken: String? = nil,
        refreshToken: String? = nil,
        tokenType: String = "Bearer",
        expiresAt: Date? = nil
    ) {
        self.accessToken = accessToken
        self.idToken = idToken
        self.refreshToken = refreshToken
        self.tokenType = tokenType
        self.expiresAt = expiresAt
    }

    /// `true` once within `leeway` seconds of expiry (30 s default, matching
    /// the server's accepted clock skew). `false` when expiry is unknown.
    public func isExpired(leeway: TimeInterval = 30, now: Date = Date()) -> Bool {
        guard let expiresAt else { return false }
        return now.addingTimeInterval(leeway) >= expiresAt
    }

    /// New tokens layered over this set: fields the refresh response omitted
    /// (typically `refresh_token`, sometimes `id_token`) are carried forward.
    public func merging(_ refreshed: TokenSet) -> TokenSet {
        TokenSet(
            accessToken: refreshed.accessToken,
            idToken: refreshed.idToken ?? idToken,
            refreshToken: refreshed.refreshToken ?? refreshToken,
            tokenType: refreshed.tokenType,
            expiresAt: refreshed.expiresAt
        )
    }
}

// MARK: - Token shape (server-side auth dispatch, mirrored)

/// How the backend decides which validator a bearer goes to — by shape, not
/// by header. Mirror of the server's dispatch so clients can route/label
/// tokens without a network call.
public enum TokenShape: String, Sendable, Equatable {
    /// Three dot-separated segments — a JWT (Cognito or legacy HMAC).
    case jwt
    /// `sk_p1_ag_…` (legacy `sk_ag_…`) — an agent API token.
    case agentKey
    /// `sk_p1_…` — an organization/project API token.
    case organizationKey
    /// Anything else — opaque; the server decides.
    case opaque

    public init(of token: String) {
        // Agent prefixes first: `sk_p1_ag_` also matches the org prefix.
        if token.hasPrefix("sk_p1_ag_") || token.hasPrefix("sk_ag_") {
            self = .agentKey
        } else if token.hasPrefix("sk_p1_") {
            self = .organizationKey
        } else if token.split(separator: ".", omittingEmptySubsequences: false).count == 3,
                  !token.contains(" ") {
            self = .jwt
        } else {
            self = .opaque
        }
    }
}

// MARK: - Wire decoding

/// OAuth/OIDC token response. Tolerates `expires_in` as a number **or** a
/// string (the relay endpoints return `"3600"`, the identity endpoints `3600`).
struct TokenResponseDTO: Decodable {
    let accessToken: String
    let idToken: String?
    let refreshToken: String?
    let tokenType: String?
    let expiresIn: Double?

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case idToken = "id_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        accessToken = try container.decode(String.self, forKey: .accessToken)
        idToken = try container.decodeIfPresent(String.self, forKey: .idToken)
        refreshToken = try container.decodeIfPresent(String.self, forKey: .refreshToken)
        tokenType = try container.decodeIfPresent(String.self, forKey: .tokenType)
        if let number = try? container.decodeIfPresent(Double.self, forKey: .expiresIn) {
            expiresIn = number
        } else if let string = try? container.decodeIfPresent(String.self, forKey: .expiresIn) {
            expiresIn = Double(string)
        } else {
            expiresIn = nil
        }
    }

    func asTokenSet(now: Date = Date()) -> TokenSet {
        TokenSet(
            accessToken: accessToken,
            idToken: idToken,
            refreshToken: refreshToken,
            tokenType: tokenType ?? "Bearer",
            expiresAt: expiresIn.map { now.addingTimeInterval($0) }
        )
    }
}
