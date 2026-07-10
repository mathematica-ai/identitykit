import Foundation

/// Client for the **P1-Identity** plane served by sublime-go: sign users in
/// (email/password or the Google/Apple OAuth relay), refresh tokens, resolve
/// who a bearer is (`/identity/me`), read the federation profile, ask access
/// questions, and introspect on-device **agent** tokens.
///
/// Every method is a thin, typed wrapper over one documented endpoint — see
/// `docs/identity-endpoints.md` for the wire contracts. The package never
/// holds privileged backend credentials: users hold their own short-lived
/// tokens, agents hold narrow `sk_p1_ag_` bearers scoped to what they may do.
public struct SublimeIdentityProvider: Sendable {
    public let baseURL: URL
    public let session: URLSession

    public init(
        baseURL: URL = URL(string: "https://api-sublime.mathematica.ai")!,
        session: URLSession = .shared
    ) {
        self.baseURL = baseURL
        self.session = session
    }

    // MARK: - User sign-in (email / password)

    /// `POST /api/v1/identity/login`. Throws
    /// ``IdentityError/unauthenticated(_:)`` on bad credentials and
    /// ``IdentityError/notConfigured(_:)`` when the pool answers with an auth
    /// challenge (MFA / forced password change) that needs the hosted UI.
    public func login(email: String, password: String) async throws -> TokenSet {
        struct Body: Encodable { let email: String; let password: String }
        let request = try HTTP.jsonRequest(
            url: endpoint("/api/v1/identity/login"),
            body: Body(email: email, password: password)
        )
        let (data, response) = try await session.data(for: request)
        try checkAuthResponse(response, data)

        struct ChallengeDTO: Decodable { let challenge: String? }
        if let challenge = (try? JSONDecoder().decode(ChallengeDTO.self, from: data))?.challenge {
            throw IdentityError.notConfigured("auth challenge \(challenge) — complete sign-in in the hosted UI")
        }
        return try decodeTokens(data)
    }

    /// `POST /api/v1/identity/refresh`. The response carries no refresh
    /// token — the returned set keeps the one you passed.
    public func refresh(refreshToken: String) async throws -> TokenSet {
        struct Body: Encodable {
            let refreshToken: String
            enum CodingKeys: String, CodingKey { case refreshToken = "refresh_token" }
        }
        let request = try HTTP.jsonRequest(
            url: endpoint("/api/v1/identity/refresh"),
            body: Body(refreshToken: refreshToken)
        )
        let (data, response) = try await session.data(for: request)
        try checkAuthResponse(response, data)
        let refreshed = try decodeTokens(data)
        return TokenSet(accessToken: "", refreshToken: refreshToken).merging(refreshed)
    }

    // MARK: - User sign-in (Google / Apple relay)

    public struct OAuthHandoff: Sendable, Equatable {
        /// Present this in the browser.
        public let authorizationURL: URL
        public let state: String
        /// Poll ``SublimeIdentityProvider/pollOAuth(sessionID:)`` with this.
        public let sessionID: String
        public let expiresAt: Date?
    }

    public struct OAuthGrant: Sendable, Equatable {
        public let tokens: TokenSet
        public let isNewUser: Bool
    }

    public enum OAuthPollResult: Sendable, Equatable {
        case pending
        case completed(OAuthGrant)
        case failed(String)
    }

    /// `POST /api/v1/auth/oauth/initiate` — start the redirect/polling flow.
    /// The server mints `state` and PKCE itself; the app opens
    /// `authorizationURL` and polls with `sessionID`.
    public func initiateOAuth(
        provider: String, redirectURI: String? = nil, clientID: String? = nil
    ) async throws -> OAuthHandoff {
        struct Body: Encodable {
            let provider: String
            let redirectUri: String?
            let clientId: String?
            enum CodingKeys: String, CodingKey {
                case provider
                case redirectUri = "redirect_uri"
                case clientId = "client_id"
            }
        }
        let request = try HTTP.jsonRequest(
            url: endpoint("/api/v1/auth/oauth/initiate"),
            body: Body(provider: provider, redirectUri: redirectURI, clientId: clientID)
        )
        let (data, response) = try await session.data(for: request)
        try HTTP.check(response, data)

        struct InitiateDTO: Decodable {
            let authUrl: String
            let state: String
            let sessionId: String
            let expiresAt: String?
            enum CodingKeys: String, CodingKey {
                case authUrl = "auth_url"
                case state
                case sessionId = "session_id"
                case expiresAt = "expires_at"
            }
        }
        let dto: InitiateDTO
        do {
            dto = try JSONDecoder().decode(InitiateDTO.self, from: data)
        } catch {
            throw IdentityError.decoding("oauth initiate response: \(error.localizedDescription)")
        }
        guard let url = URL(string: dto.authUrl) else {
            throw IdentityError.decoding("oauth initiate returned an invalid auth_url")
        }
        return OAuthHandoff(
            authorizationURL: url,
            state: dto.state,
            sessionID: dto.sessionId,
            expiresAt: dto.expiresAt.flatMap(RFC3339.date(from:))
        )
    }

    /// `GET /api/v1/auth/oauth/poll/:session_id`. One-time read server-side:
    /// a `.completed` result is deleted after the first successful fetch, so
    /// persist the tokens immediately.
    public func pollOAuth(sessionID: String) async throws -> OAuthPollResult {
        let request = try HTTP.jsonRequest(
            url: endpoint("/api/v1/auth/oauth/poll/\(sessionID)"), method: "GET"
        )
        let (data, response) = try await session.data(for: request)
        try HTTP.check(response, data)

        struct PollDTO: Decodable { let status: String; let error: String?; let newUser: Bool?
            enum CodingKeys: String, CodingKey { case status, error; case newUser = "new_user" }
        }
        guard let dto = try? JSONDecoder().decode(PollDTO.self, from: data) else {
            throw IdentityError.decoding("oauth poll response")
        }
        switch dto.status {
        case "pending":
            return .pending
        case "completed":
            let tokens = try decodeTokens(data)
            return .completed(OAuthGrant(tokens: tokens, isNewUser: dto.newUser ?? false))
        case "error":
            return .failed(dto.error ?? "unknown OAuth error")
        default:
            throw IdentityError.decoding("oauth poll returned unknown status \(dto.status)")
        }
    }

    /// `POST /api/v1/auth/oauth/exchange` — native flow: the app already got
    /// a Google/Apple ID token from the platform SDK and swaps it directly.
    public func exchangeProviderToken(provider: String, token: String) async throws -> OAuthGrant {
        struct Body: Encodable { let provider: String; let token: String }
        let request = try HTTP.jsonRequest(
            url: endpoint("/api/v1/auth/oauth/exchange"),
            body: Body(provider: provider, token: token)
        )
        let (data, response) = try await session.data(for: request)
        try checkAuthResponse(response, data)

        struct ExchangeDTO: Decodable { let newUser: Bool?
            enum CodingKeys: String, CodingKey { case newUser = "new_user" }
        }
        let isNewUser = (try? JSONDecoder().decode(ExchangeDTO.self, from: data))?.newUser ?? false
        return OAuthGrant(tokens: try decodeTokens(data), isNewUser: isNewUser)
    }

    // MARK: - Who am I / federation

    public struct FederatedUser: Sendable, Equatable {
        public let principal: IdentityPrincipal
        public let federation: FederationProfile
    }

    /// `GET /api/v1/identity/me` — resolve the bearer into a principal plus
    /// its compiled federation profile.
    public func me(accessToken: String) async throws -> FederatedUser {
        let request = try HTTP.jsonRequest(
            url: endpoint("/api/v1/identity/me"), method: "GET", bearer: accessToken
        )
        let (data, response) = try await session.data(for: request)
        try checkAuthResponse(response, data)
        do {
            let dto = try JSONDecoder().decode(MeDTO.self, from: data)
            return FederatedUser(principal: dto.user.asPrincipal(), federation: dto.federation)
        } catch {
            throw IdentityError.decoding("identity/me response: \(error.localizedDescription)")
        }
    }

    /// `GET /api/v1/identity/federation` — the access profile only.
    public func federation(accessToken: String) async throws -> FederationProfile {
        let request = try HTTP.jsonRequest(
            url: endpoint("/api/v1/identity/federation"), method: "GET", bearer: accessToken
        )
        let (data, response) = try await session.data(for: request)
        try checkAuthResponse(response, data)
        do {
            return try JSONDecoder().decode(FederationProfile.self, from: data)
        } catch {
            throw IdentityError.decoding("federation profile: \(error.localizedDescription)")
        }
    }

    /// `GET /api/v1/identity/access/check` — the server-authoritative gate.
    /// Pass at least one criterion.
    public func checkAccess(
        accessToken: String,
        product: String? = nil,
        organization: String? = nil,
        role: String? = nil,
        suiteRole: String? = nil
    ) async throws -> Bool {
        guard var components = URLComponents(
            url: endpoint("/api/v1/identity/access/check"), resolvingAgainstBaseURL: true
        ) else { throw IdentityError.decoding("invalid base URL") }
        var items: [URLQueryItem] = []
        if let product { items.append(URLQueryItem(name: "product", value: product)) }
        if let organization { items.append(URLQueryItem(name: "org", value: organization)) }
        if let role { items.append(URLQueryItem(name: "role", value: role)) }
        if let suiteRole { items.append(URLQueryItem(name: "suite_role", value: suiteRole)) }
        guard !items.isEmpty else {
            throw IdentityError.notConfigured("access check needs at least one criterion")
        }
        components.queryItems = items
        guard let url = components.url else { throw IdentityError.decoding("invalid access check URL") }

        let request = try HTTP.jsonRequest(url: url, method: "GET", bearer: accessToken)
        let (data, response) = try await session.data(for: request)
        try checkAuthResponse(response, data)

        struct DecisionDTO: Decodable { let allowed: Bool }
        do {
            return try JSONDecoder().decode(DecisionDTO.self, from: data).allowed
        } catch {
            throw IdentityError.decoding("access check response: \(error.localizedDescription)")
        }
    }

    // MARK: - Agents

    /// `POST /api/v1/auth/agent/introspect` — validate an on-device agent's
    /// `sk_p1_ag_` bearer and learn its identity, org, scopes, and expiry.
    /// The token being introspected **is** the Authorization header; there is
    /// no body and no shared secret. Inactive tokens come back as
    /// `active == false`, not as an error.
    public func introspectAgent(token: String) async throws -> AgentIntrospection {
        let request = try HTTP.jsonRequest(
            url: endpoint("/api/v1/auth/agent/introspect"), bearer: token
        )
        let (data, response) = try await session.data(for: request)
        try HTTP.check(response, data)
        do {
            return try JSONDecoder().decode(AgentIntrospection.self, from: data)
        } catch {
            throw IdentityError.decoding("agent introspection: \(error.localizedDescription)")
        }
    }

    /// Convenience: introspect and return the principal, or throw
    /// ``IdentityError/unauthenticated(_:)`` when the token is inactive.
    public func agentPrincipal(token: String) async throws -> IdentityPrincipal {
        let introspection = try await introspectAgent(token: token)
        guard let principal = introspection.principal else {
            throw IdentityError.unauthenticated("agent token is inactive (expired, revoked, or unknown)")
        }
        return principal
    }

    // MARK: - Internals

    private func endpoint(_ path: String) -> URL {
        var url = baseURL
        for component in path.split(separator: "/") {
            url.appendPathComponent(String(component))
        }
        return url
    }

    /// 401/403 map to ``IdentityError/unauthenticated(_:)`` with the server's
    /// `error` message; everything else non-2xx stays ``IdentityError/http(status:body:)``.
    private func checkAuthResponse(_ response: URLResponse, _ data: Data) throws {
        guard let http = response as? HTTPURLResponse else { return }
        if http.statusCode == 401 || http.statusCode == 403 {
            struct ErrorDTO: Decodable { let error: String?; let code: String? }
            let dto = try? JSONDecoder().decode(ErrorDTO.self, from: data)
            throw IdentityError.unauthenticated(dto?.error ?? dto?.code ?? "HTTP \(http.statusCode)")
        }
        try HTTP.check(response, data)
    }

    private func decodeTokens(_ data: Data) throws -> TokenSet {
        do {
            return try JSONDecoder().decode(TokenResponseDTO.self, from: data).asTokenSet()
        } catch {
            throw IdentityError.decoding("token response: \(error.localizedDescription)")
        }
    }
}

// MARK: - /identity/me wire shape

private struct MeDTO: Decodable {
    let user: MeUserDTO
    let federation: FederationProfile
}

private struct MeUserDTO: Decodable {
    let subject: String
    let username: String?
    let email: String?
    let groups: [String]?
    let customClaims: [String: AnyDecodable]?

    enum CodingKeys: String, CodingKey {
        case subject, username, email, groups
        case customClaims = "custom_claims"
    }

    func asPrincipal() -> IdentityPrincipal {
        var claims: [String: String] = [:]
        if let customClaims {
            for (key, value) in customClaims {
                if let string = value.stringValue, !string.isEmpty { claims[key] = string }
            }
        }
        return IdentityPrincipal(
            id: subject,
            kind: .user,
            email: email,
            displayName: username,
            organization: claims["custom:org_ids"]?.split(separator: ",").first.map(String.init),
            scopes: groups ?? [],
            claims: claims
        )
    }
}

/// Lossless decode of heterogeneous JSON claim values as strings.
struct AnyDecodable: Decodable {
    let stringValue: String?

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let s = try? container.decode(String.self) {
            stringValue = s.isEmpty ? nil : s
        } else if let n = try? container.decode(Int.self) {
            stringValue = String(n)
        } else if let d = try? container.decode(Double.self) {
            stringValue = String(d)
        } else if let b = try? container.decode(Bool.self) {
            stringValue = String(b)
        } else {
            stringValue = nil
        }
    }
}
