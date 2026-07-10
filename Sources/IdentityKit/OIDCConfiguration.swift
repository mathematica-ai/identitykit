import Foundation

/// An issuer's OIDC discovery document (`/.well-known/openid-configuration`) —
/// the endpoints ``AuthorizationCodeFlow`` and ``DeviceCodeFlow`` run against.
public struct OIDCConfiguration: Codable, Sendable, Equatable {
    public let issuer: String
    public let authorizationEndpoint: URL
    public let tokenEndpoint: URL
    public let userinfoEndpoint: URL?
    public let jwksURI: URL?
    /// Present when the issuer supports the RFC 8628 device flow.
    public let deviceAuthorizationEndpoint: URL?
    public let endSessionEndpoint: URL?

    enum CodingKeys: String, CodingKey {
        case issuer
        case authorizationEndpoint = "authorization_endpoint"
        case tokenEndpoint = "token_endpoint"
        case userinfoEndpoint = "userinfo_endpoint"
        case jwksURI = "jwks_uri"
        case deviceAuthorizationEndpoint = "device_authorization_endpoint"
        case endSessionEndpoint = "end_session_endpoint"
    }

    public init(
        issuer: String,
        authorizationEndpoint: URL,
        tokenEndpoint: URL,
        userinfoEndpoint: URL? = nil,
        jwksURI: URL? = nil,
        deviceAuthorizationEndpoint: URL? = nil,
        endSessionEndpoint: URL? = nil
    ) {
        self.issuer = issuer
        self.authorizationEndpoint = authorizationEndpoint
        self.tokenEndpoint = tokenEndpoint
        self.userinfoEndpoint = userinfoEndpoint
        self.jwksURI = jwksURI
        self.deviceAuthorizationEndpoint = deviceAuthorizationEndpoint
        self.endSessionEndpoint = endSessionEndpoint
    }

    /// Fetch and decode the discovery document for `provider`.
    public static func discover(
        for provider: SSOProvider, session: URLSession = .shared
    ) async throws -> OIDCConfiguration {
        try await discover(discoveryURL: provider.discoveryURL, session: session)
    }

    public static func discover(
        discoveryURL: URL, session: URLSession = .shared
    ) async throws -> OIDCConfiguration {
        let (data, response) = try await session.data(from: discoveryURL)
        try HTTP.check(response, data)
        do {
            return try JSONDecoder().decode(OIDCConfiguration.self, from: data)
        } catch {
            throw IdentityError.decoding("discovery document: \(error.localizedDescription)")
        }
    }
}
