import Foundation

/// OIDC authorization-code flow with PKCE — UI-agnostic. The package builds
/// the authorize URL and exchanges the code; **the app owns the browser**
/// (`ASWebAuthenticationSession`, an external browser, a webview) and hands
/// the callback URL back. No client secret is ever involved: public clients
/// authenticate the exchange with the PKCE verifier alone.
///
/// ```swift
/// let flow = AuthorizationCodeFlow(
///     configuration: config, clientID: "my-app",
///     redirectURI: URL(string: "myapp://auth/callback")!,
///     scopes: ["openid", "profile", "email"]
/// )
/// let pkce = PKCE()
/// let state = PKCE.state()
/// let url = flow.authorizationURL(pkce: pkce, state: state)
/// // … app presents `url`, receives `callback` …
/// let code = try AuthorizationCodeFlow.code(fromCallback: callback, expectedState: state)
/// let tokens = try await flow.exchange(code: code, pkce: pkce)
/// ```
public struct AuthorizationCodeFlow: Sendable {
    public let configuration: OIDCConfiguration
    public let clientID: String
    public let redirectURI: URL
    public let scopes: [String]
    public let session: URLSession

    public init(
        configuration: OIDCConfiguration,
        clientID: String,
        redirectURI: URL,
        scopes: [String] = ["openid", "profile", "email"],
        session: URLSession = .shared
    ) {
        self.configuration = configuration
        self.clientID = clientID
        self.redirectURI = redirectURI
        self.scopes = scopes
        self.session = session
    }

    /// The URL to present in the browser. Always carries `state` (CSRF) and
    /// an S256 PKCE challenge; add provider extras via `extraParameters`
    /// (e.g. `["prompt": "login"]`).
    public func authorizationURL(
        pkce: PKCE, state: String, nonce: String? = nil, extraParameters: [String: String] = [:]
    ) -> URL {
        var components = URLComponents(
            url: configuration.authorizationEndpoint, resolvingAgainstBaseURL: true
        ) ?? URLComponents()
        var items = components.queryItems ?? []
        items.append(contentsOf: [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI.absoluteString),
            URLQueryItem(name: "scope", value: scopes.joined(separator: " ")),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: pkce.codeChallenge),
            URLQueryItem(name: "code_challenge_method", value: pkce.method),
        ])
        if let nonce { items.append(URLQueryItem(name: "nonce", value: nonce)) }
        for (name, value) in extraParameters.sorted(by: { $0.key < $1.key }) {
            items.append(URLQueryItem(name: name, value: value))
        }
        components.queryItems = items
        return components.url ?? configuration.authorizationEndpoint
    }

    /// Extract the authorization code from the redirect the app received.
    /// Throws ``IdentityError/stateMismatch`` when `state` differs from
    /// `expectedState`, ``IdentityError/callbackDenied(_:)`` when the provider
    /// sent `error=` (e.g. the user cancelled).
    public static func code(fromCallback url: URL, expectedState: String) throws -> String {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: true)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first(where: { $0.name == name })?.value }

        if let error = value("error") {
            let detail = value("error_description") ?? error
            throw IdentityError.callbackDenied(detail)
        }
        guard value("state") == expectedState else { throw IdentityError.stateMismatch }
        guard let code = value("code"), !code.isEmpty else {
            throw IdentityError.decoding("callback carried no authorization code")
        }
        return code
    }

    /// Exchange the authorization code (plus the PKCE verifier) for tokens.
    public func exchange(code: String, pkce: PKCE) async throws -> TokenSet {
        try await requestTokens([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirectURI.absoluteString),
            ("client_id", clientID),
            ("code_verifier", pkce.codeVerifier),
        ])
    }

    /// Refresh the access token. The returned set keeps the refresh token you
    /// passed when the issuer omits a new one (Cognito always omits it).
    public func refresh(refreshToken: String) async throws -> TokenSet {
        let refreshed = try await requestTokens([
            ("grant_type", "refresh_token"),
            ("refresh_token", refreshToken),
            ("client_id", clientID),
        ])
        return TokenSet(accessToken: "", refreshToken: refreshToken).merging(refreshed)
    }

    private func requestTokens(_ fields: [(String, String)]) async throws -> TokenSet {
        let request = HTTP.formRequest(url: configuration.tokenEndpoint, fields: fields)
        let (data, response) = try await session.data(for: request)
        try HTTP.check(response, data)
        do {
            return try JSONDecoder().decode(TokenResponseDTO.self, from: data).asTokenSet()
        } catch {
            throw IdentityError.decoding("token response: \(error.localizedDescription)")
        }
    }
}
