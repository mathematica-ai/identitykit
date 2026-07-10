import XCTest
@testable import IdentityKit

// MARK: - URLProtocol stub (deterministic, no real network)

final class StubURLProtocol: URLProtocol {
    nonisolated(unsafe) static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse)); return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }
    override func stopLoading() {}
}

private func stubSession() -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [StubURLProtocol.self]
    return URLSession(configuration: config)
}

private func ok(_ url: URL, _ json: String, status: Int = 200) -> (HTTPURLResponse, Data) {
    (HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!, Data(json.utf8))
}

private func bodyString(_ request: URLRequest) -> String {
    if let body = request.httpBody { return String(data: body, encoding: .utf8) ?? "" }
    guard let stream = request.httpBodyStream else { return "" }
    stream.open(); defer { stream.close() }
    var data = Data()
    let bufferSize = 4096
    let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: bufferSize)
    defer { buffer.deallocate() }
    while stream.hasBytesAvailable {
        let read = stream.read(buffer, maxLength: bufferSize)
        if read <= 0 { break }
        data.append(buffer, count: read)
    }
    return String(data: data, encoding: .utf8) ?? ""
}

/// Unsigned JWT with the given payload object — for unverified-decode tests.
private func fakeJWT(_ payload: [String: Any]) -> String {
    let header = Data(#"{"alg":"RS256","typ":"JWT"}"#.utf8).base64URLEncodedString()
    let body = try! JSONSerialization.data(withJSONObject: payload)
    return "\(header).\(body.base64URLEncodedString()).sig"
}

// MARK: - Token shape

final class TokenShapeTests: XCTestCase {
    func testAgentPrefixesClassifyBeforeOrgPrefix() {
        XCTAssertEqual(TokenShape(of: "sk_p1_ag_" + String(repeating: "a", count: 42)), .agentKey)
        XCTAssertEqual(TokenShape(of: "sk_ag_legacy123"), .agentKey)
        XCTAssertEqual(TokenShape(of: "sk_p1_" + String(repeating: "b", count: 42)), .organizationKey)
    }

    func testJWTAndOpaque() {
        XCTAssertEqual(TokenShape(of: fakeJWT(["sub": "u1"])), .jwt)
        XCTAssertEqual(TokenShape(of: "something-else"), .opaque)
        XCTAssertEqual(TokenShape(of: "two.parts"), .opaque)
    }
}

// MARK: - JWT claims

final class JWTClaimsTests: XCTestCase {
    func testDecodeSubjectEmailGroupsAndAudience() throws {
        let token = fakeJWT([
            "sub": "user-123",
            "iss": "https://cognito-idp.eu-west-3.amazonaws.com/eu-west-3_TEST",
            "aud": "client-1",
            "email": "dev@example.com",
            "cognito:groups": ["product:polymorph:viewer", "suite:admin"],
            "token_use": "id",
            "exp": 4_102_444_800,
        ])
        let claims = try XCTUnwrap(JWTClaims(unverified: token))
        XCTAssertEqual(claims.subject, "user-123")
        XCTAssertEqual(claims.audience, ["client-1"])
        XCTAssertEqual(claims.email, "dev@example.com")
        XCTAssertEqual(claims.groups, ["product:polymorph:viewer", "suite:admin"])
        XCTAssertEqual(claims.tokenUse, "id")
        XCTAssertFalse(claims.isExpired())
        XCTAssertEqual(claims.raw["cognito:groups"], "product:polymorph:viewer,suite:admin")
    }

    func testExpiryLeeway() throws {
        let token = fakeJWT(["sub": "u", "exp": Date().timeIntervalSince1970 + 10])
        let claims = try XCTUnwrap(JWTClaims(unverified: token))
        XCTAssertTrue(claims.isExpired(leeway: 30), "10s left is inside the 30s leeway")
        XCTAssertFalse(claims.isExpired(leeway: 0))
    }

    func testGarbageIsNil() {
        XCTAssertNil(JWTClaims(unverified: "not-a-jwt"))
        XCTAssertNil(JWTClaims(unverified: "a.%%%%.c"))
    }
}

// MARK: - PKCE

final class PKCETests: XCTestCase {
    func testRFC7636ReferenceVector() {
        let pkce = PKCE(codeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        XCTAssertEqual(pkce.codeChallenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        XCTAssertEqual(pkce.method, "S256")
    }

    func testGeneratedVerifierIsUnreservedAndUnique() {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        let a = PKCE(), b = PKCE()
        XCTAssertEqual(a.codeVerifier.count, 64)
        XCTAssertTrue(a.codeVerifier.unicodeScalars.allSatisfy(allowed.contains))
        XCTAssertNotEqual(a.codeVerifier, b.codeVerifier)
        XCTAssertNotEqual(PKCE.state(), PKCE.state())
    }
}

// MARK: - Access scopes

final class AccessScopeTests: XCTestCase {
    func testGrammarRoundTrip() {
        let cases: [(String, AccessScope)] = [
            ("suite:admin", .suite(role: "admin")),
            ("product:polymorph:viewer", .product(name: "polymorph", role: "viewer")),
            ("org:65f1:member", .organization(id: "65f1", role: "member")),
            ("mcp:tools/call:knowledge_search", .mcpTool(name: "knowledge_search")),
            ("api:process:run:daily-sync", .processRun(workflowRef: "daily-sync")),
            ("db:classic_tax", .database(name: "classic_tax")),
            ("db:*", .wildcard(family: "db")),
            ("mcp:*", .wildcard(family: "mcp")),
            ("something:odd:extra:bits:here", .raw("something:odd:extra:bits:here")),
        ]
        for (wire, expected) in cases {
            XCTAssertEqual(AccessScope(wire), expected, wire)
            XCTAssertEqual(AccessScope(wire).rawValue, wire, wire)
        }
    }
}

// MARK: - Federation profile

final class FederationProfileTests: XCTestCase {
    func testDecodesWrappedAndBareRoleShapes() throws {
        let json = #"""
        {
          "suite_roles": ["admin"],
          "products": {"polymorph": {"roles": ["viewer", "editor"]}},
          "organizations": {"65f1": ["member"]}
        }
        """#
        let profile = try JSONDecoder().decode(FederationProfile.self, from: Data(json.utf8))
        XCTAssertEqual(profile.suiteRoles, ["admin"])
        XCTAssertEqual(profile.products["polymorph"], ["viewer", "editor"])
        XCTAssertEqual(profile.organizations["65f1"], ["member"])
    }

    func testAllowsChecksAndSuiteAdminBypass() {
        let profile = FederationProfile(
            suiteRoles: [],
            products: ["polymorph": ["viewer"]],
            organizations: ["65f1": ["member"]]
        )
        XCTAssertTrue(profile.allows(product: "polymorph", role: "viewer"))
        XCTAssertFalse(profile.allows(product: "polymorph", role: "editor"))
        XCTAssertTrue(profile.allows(organization: "65f1", role: "member"))
        XCTAssertFalse(profile.allows(organization: "other", role: "member"))

        let admin = FederationProfile(suiteRoles: ["admin"])
        XCTAssertTrue(admin.allows(product: "anything", role: "editor"))
        XCTAssertTrue(admin.hasSuiteRole("admin"))
    }
}

// MARK: - SSO provider directory

final class SSOProviderTests: XCTestCase {
    func testP1IdentityIsTheDefaultFirstParty() {
        let p1 = SSOProvider.p1Identity()
        XCTAssertEqual(p1.id, "p1-identity")
        XCTAssertEqual(p1.name, "P1-Identity")
        XCTAssertEqual(p1.issuer.absoluteString, "https://api-sublime.mathematica.ai")
    }

    func testMarketIssuersAndDiscoveryURLs() {
        XCTAssertEqual(
            SSOProvider.okta(domain: "acme.okta.com").issuer.absoluteString,
            "https://acme.okta.com/oauth2/default"
        )
        XCTAssertEqual(
            SSOProvider.microsoftEntraID(tenant: "contoso.com").issuer.absoluteString,
            "https://login.microsoftonline.com/contoso.com/v2.0"
        )
        XCTAssertEqual(
            SSOProvider.awsCognito(region: "eu-west-3", userPoolID: "eu-west-3_VyzPuy30G").issuer.absoluteString,
            "https://cognito-idp.eu-west-3.amazonaws.com/eu-west-3_VyzPuy30G"
        )
        XCTAssertEqual(
            SSOProvider.keycloak(baseURL: URL(string: "https://sso.acme.dev")!, realm: "main").issuer.absoluteString,
            "https://sso.acme.dev/realms/main"
        )
        XCTAssertEqual(
            SSOProvider.google.discoveryURL.absoluteString,
            "https://accounts.google.com/.well-known/openid-configuration"
        )
        XCTAssertEqual(
            SSOProvider.auth0(domain: "https://acme.eu.auth0.com/").issuer.absoluteString,
            "https://acme.eu.auth0.com", "scheme and trailing slash are normalized away"
        )
    }
}

// MARK: - OIDC discovery

final class OIDCConfigurationTests: XCTestCase {
    func testDiscoverDecodesEndpoints() async throws {
        let provider = SSOProvider.okta(domain: "acme.okta.com")
        StubURLProtocol.handler = { request in
            XCTAssertEqual(
                request.url?.absoluteString,
                "https://acme.okta.com/oauth2/default/.well-known/openid-configuration"
            )
            return ok(request.url!, #"""
            {
              "issuer": "https://acme.okta.com/oauth2/default",
              "authorization_endpoint": "https://acme.okta.com/oauth2/default/v1/authorize",
              "token_endpoint": "https://acme.okta.com/oauth2/default/v1/token",
              "jwks_uri": "https://acme.okta.com/oauth2/default/v1/keys",
              "device_authorization_endpoint": "https://acme.okta.com/oauth2/default/v1/device/authorize"
            }
            """#)
        }
        let config = try await OIDCConfiguration.discover(for: provider, session: stubSession())
        XCTAssertEqual(config.issuer, "https://acme.okta.com/oauth2/default")
        XCTAssertEqual(config.tokenEndpoint.lastPathComponent, "token")
        XCTAssertNotNil(config.deviceAuthorizationEndpoint)
        XCTAssertNil(config.endSessionEndpoint)
    }
}

// MARK: - Authorization-code flow

final class AuthorizationCodeFlowTests: XCTestCase {
    private var config: OIDCConfiguration {
        OIDCConfiguration(
            issuer: "https://idp.example.com",
            authorizationEndpoint: URL(string: "https://idp.example.com/authorize")!,
            tokenEndpoint: URL(string: "https://idp.example.com/token")!
        )
    }

    private func flow(session: URLSession = .shared) -> AuthorizationCodeFlow {
        AuthorizationCodeFlow(
            configuration: config,
            clientID: "client-1",
            redirectURI: URL(string: "myapp://auth/callback")!,
            scopes: ["openid", "email"],
            session: session
        )
    }

    func testAuthorizationURLCarriesPKCEAndState() throws {
        let pkce = PKCE(codeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        let url = flow().authorizationURL(pkce: pkce, state: "st-1", nonce: "n-1")
        let items = URLComponents(url: url, resolvingAgainstBaseURL: true)!.queryItems!
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }
        XCTAssertEqual(value("response_type"), "code")
        XCTAssertEqual(value("client_id"), "client-1")
        XCTAssertEqual(value("redirect_uri"), "myapp://auth/callback")
        XCTAssertEqual(value("scope"), "openid email")
        XCTAssertEqual(value("state"), "st-1")
        XCTAssertEqual(value("nonce"), "n-1")
        XCTAssertEqual(value("code_challenge"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        XCTAssertEqual(value("code_challenge_method"), "S256")
    }

    func testCallbackParsing() throws {
        let good = URL(string: "myapp://auth/callback?code=abc&state=st-1")!
        XCTAssertEqual(try AuthorizationCodeFlow.code(fromCallback: good, expectedState: "st-1"), "abc")

        let tampered = URL(string: "myapp://auth/callback?code=abc&state=EVIL")!
        XCTAssertThrowsError(try AuthorizationCodeFlow.code(fromCallback: tampered, expectedState: "st-1")) {
            guard case IdentityError.stateMismatch = $0 else { return XCTFail("expected stateMismatch") }
        }

        let denied = URL(string: "myapp://auth/callback?error=access_denied&state=st-1")!
        XCTAssertThrowsError(try AuthorizationCodeFlow.code(fromCallback: denied, expectedState: "st-1")) {
            guard case IdentityError.callbackDenied = $0 else { return XCTFail("expected callbackDenied") }
        }
    }

    func testExchangePostsFormAndDecodesTokens() async throws {
        let pkce = PKCE()
        StubURLProtocol.handler = { request in
            XCTAssertEqual(request.httpMethod, "POST")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/x-www-form-urlencoded")
            let body = bodyString(request)
            XCTAssertTrue(body.contains("grant_type=authorization_code"))
            XCTAssertTrue(body.contains("code=the-code"))
            XCTAssertTrue(body.contains("code_verifier=\(pkce.codeVerifier)"))
            return ok(request.url!, #"{"access_token":"at","refresh_token":"rt","token_type":"Bearer","expires_in":3600}"#)
        }
        let tokens = try await flow(session: stubSession()).exchange(code: "the-code", pkce: pkce)
        XCTAssertEqual(tokens.accessToken, "at")
        XCTAssertEqual(tokens.refreshToken, "rt")
        XCTAssertFalse(tokens.isExpired())
    }

    func testRefreshKeepsOriginalRefreshToken() async throws {
        StubURLProtocol.handler = { request in
            XCTAssertTrue(bodyString(request).contains("grant_type=refresh_token"))
            return ok(request.url!, #"{"access_token":"at2","id_token":"id2","token_type":"Bearer","expires_in":3600}"#)
        }
        let tokens = try await flow(session: stubSession()).refresh(refreshToken: "rt-original")
        XCTAssertEqual(tokens.accessToken, "at2")
        XCTAssertEqual(tokens.refreshToken, "rt-original", "issuer omitted refresh_token — original survives")
    }
}

// MARK: - Device-code flow (agents / headless)

final class DeviceCodeFlowTests: XCTestCase {
    private func config(deviceEndpoint: Bool = true) -> OIDCConfiguration {
        OIDCConfiguration(
            issuer: "https://idp.example.com",
            authorizationEndpoint: URL(string: "https://idp.example.com/authorize")!,
            tokenEndpoint: URL(string: "https://idp.example.com/token")!,
            deviceAuthorizationEndpoint: deviceEndpoint
                ? URL(string: "https://idp.example.com/device/authorize") : nil
        )
    }

    func testStartRequiresDeviceEndpoint() async {
        let flow = DeviceCodeFlow(configuration: config(deviceEndpoint: false), clientID: "c")
        do {
            _ = try await flow.start()
            XCTFail("expected notConfigured")
        } catch {
            guard case IdentityError.notConfigured = error else { return XCTFail("\(error)") }
        }
    }

    func testStartThenPollPendingThenGranted() async throws {
        nonisolated(unsafe) var polls = 0
        StubURLProtocol.handler = { request in
            switch request.url!.path {
            case "/device/authorize":
                return ok(request.url!, #"""
                {"device_code":"dc-1","user_code":"WDJB-MJHT",
                 "verification_uri":"https://idp.example.com/activate",
                 "verification_uri_complete":"https://idp.example.com/activate?user_code=WDJB-MJHT",
                 "expires_in":1800,"interval":5}
                """#)
            case "/token":
                polls += 1
                if polls == 1 {
                    return ok(request.url!, #"{"error":"authorization_pending"}"#, status: 400)
                }
                return ok(request.url!, #"{"access_token":"at","token_type":"Bearer","expires_in":3600}"#)
            default:
                XCTFail("unexpected \(request.url!)"); throw URLError(.badURL)
            }
        }
        let flow = DeviceCodeFlow(configuration: config(), clientID: "c", session: stubSession())
        let authorization = try await flow.start()
        XCTAssertEqual(authorization.userCode, "WDJB-MJHT")
        XCTAssertEqual(authorization.interval, 5)

        let pending = try await flow.poll(authorization)
        XCTAssertNil(pending)
        let tokens = try await flow.poll(authorization)
        XCTAssertEqual(tokens?.accessToken, "at")
    }

    func testDenialThrowsUnauthenticated() async throws {
        StubURLProtocol.handler = { request in
            ok(request.url!, #"{"error":"access_denied"}"#, status: 400)
        }
        let flow = DeviceCodeFlow(configuration: config(), clientID: "c", session: stubSession())
        let authorization = DeviceCodeFlow.DeviceAuthorization(
            deviceCode: "dc", userCode: "u", verificationURI: URL(string: "https://x")!,
            verificationURIComplete: nil, expiresAt: Date().addingTimeInterval(60), interval: 5
        )
        do {
            _ = try await flow.poll(authorization)
            XCTFail("expected unauthenticated")
        } catch {
            guard case IdentityError.unauthenticated = error else { return XCTFail("\(error)") }
        }
    }
}

// MARK: - SublimeIdentityProvider (P1-Identity plane)

final class SublimeIdentityProviderTests: XCTestCase {
    private let base = URL(string: "https://api-sublime.mathematica.ai")!
    private var provider: SublimeIdentityProvider {
        SublimeIdentityProvider(baseURL: base, session: stubSession())
    }

    func testLoginDecodesNumericExpiresIn() async throws {
        StubURLProtocol.handler = { request in
            XCTAssertEqual(request.url?.path, "/api/v1/identity/login")
            XCTAssertTrue(bodyString(request).contains("\"email\":\"dev@example.com\""))
            return ok(request.url!, #"""
            {"access_token":"at","id_token":"it","refresh_token":"rt",
             "expires_in":3600,"token_type":"Bearer"}
            """#)
        }
        let tokens = try await provider.login(email: "dev@example.com", password: "secret")
        XCTAssertEqual(tokens.accessToken, "at")
        XCTAssertEqual(tokens.refreshToken, "rt")
        XCTAssertNotNil(tokens.expiresAt)
    }

    func testLoginMapsInvalidCredentialsToUnauthenticated() async {
        StubURLProtocol.handler = { request in
            ok(request.url!, #"{"error":"Incorrect email or password.","code":"invalid_credentials"}"#, status: 401)
        }
        do {
            _ = try await provider.login(email: "dev@example.com", password: "wrong")
            XCTFail("expected unauthenticated")
        } catch {
            guard case IdentityError.unauthenticated(let why) = error else { return XCTFail("\(error)") }
            XCTAssertTrue(why.contains("Incorrect email or password"))
        }
    }

    func testLoginSurfacesChallenge() async {
        StubURLProtocol.handler = { request in
            ok(request.url!, #"{"challenge":"NEW_PASSWORD_REQUIRED"}"#)
        }
        do {
            _ = try await provider.login(email: "dev@example.com", password: "old")
            XCTFail("expected notConfigured")
        } catch {
            guard case IdentityError.notConfigured(let why) = error else { return XCTFail("\(error)") }
            XCTAssertTrue(why.contains("NEW_PASSWORD_REQUIRED"))
        }
    }

    func testRefreshKeepsOriginalRefreshToken() async throws {
        StubURLProtocol.handler = { request in
            XCTAssertEqual(request.url?.path, "/api/v1/identity/refresh")
            return ok(request.url!, #"{"access_token":"at2","id_token":"it2","expires_in":3600,"token_type":"Bearer"}"#)
        }
        let tokens = try await provider.refresh(refreshToken: "rt-original")
        XCTAssertEqual(tokens.accessToken, "at2")
        XCTAssertEqual(tokens.refreshToken, "rt-original")
    }

    func testInitiateAndPollOAuth() async throws {
        StubURLProtocol.handler = { request in
            switch request.url!.path {
            case "/api/v1/auth/oauth/initiate":
                XCTAssertTrue(bodyString(request).contains("\"provider\":\"google\""))
                return ok(request.url!, #"""
                {"auth_url":"https://accounts.google.com/o/oauth2/auth?x=1","state":"st",
                 "session_id":"sess-1","expires_at":"2026-07-10T13:00:00Z"}
                """#)
            case "/api/v1/auth/oauth/poll/sess-1":
                return ok(request.url!, #"""
                {"status":"completed","access_token":"at","id_token":"it","refresh_token":"rt",
                 "token_type":"Bearer","expires_in":"3600","new_user":true}
                """#)
            default:
                XCTFail("unexpected \(request.url!)"); throw URLError(.badURL)
            }
        }
        let handoff = try await provider.initiateOAuth(provider: "google", clientID: "matext-desktop")
        XCTAssertEqual(handoff.sessionID, "sess-1")
        XCTAssertEqual(handoff.authorizationURL.host, "accounts.google.com")
        XCTAssertNotNil(handoff.expiresAt)

        let result = try await provider.pollOAuth(sessionID: handoff.sessionID)
        guard case .completed(let grant) = result else { return XCTFail("expected completed") }
        XCTAssertEqual(grant.tokens.accessToken, "at")
        XCTAssertTrue(grant.isNewUser)
        XCTAssertNotNil(grant.tokens.expiresAt, "string expires_in must still yield an expiry")
    }

    func testPollPendingAndError() async throws {
        StubURLProtocol.handler = { request in
            ok(request.url!, #"{"status":"pending","message":"OAuth authentication in progress. Please wait..."}"#)
        }
        var result = try await provider.pollOAuth(sessionID: "s")
        XCTAssertEqual(result, .pending)

        StubURLProtocol.handler = { request in
            ok(request.url!, #"{"status":"error","error":"state expired"}"#)
        }
        result = try await provider.pollOAuth(sessionID: "s")
        XCTAssertEqual(result, .failed("state expired"))
    }

    func testExchangeProviderTokenDecodesStringExpiresIn() async throws {
        StubURLProtocol.handler = { request in
            XCTAssertEqual(request.url?.path, "/api/v1/auth/oauth/exchange")
            return ok(request.url!, #"""
            {"access_token":"at","id_token":"it","refresh_token":"rt","token_type":"Bearer",
             "expires_in":"3600","new_user":false,"provider":"apple"}
            """#)
        }
        let grant = try await provider.exchangeProviderToken(provider: "apple", token: "apple-id-token")
        XCTAssertEqual(grant.tokens.refreshToken, "rt")
        XCTAssertFalse(grant.isNewUser)
        XCTAssertNotNil(grant.tokens.expiresAt)
    }

    func testMeMapsPrincipalAndFederation() async throws {
        StubURLProtocol.handler = { request in
            XCTAssertEqual(request.url?.path, "/api/v1/identity/me")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer the-jwt")
            return ok(request.url!, #"""
            {"user":{"subject":"sub-1","username":"bruno","email":"dev@example.com",
                     "issuer":"https://cognito-idp.eu-west-3.amazonaws.com/x","token_use":"access",
                     "groups":["product:polymorph:viewer"],
                     "custom_claims":{"custom:org_ids":"65f1,65f2","plan":42}},
             "federation":{"suite_roles":[],"products":{"polymorph":{"roles":["viewer"]}},
                           "organizations":{"65f1":{"roles":["member"]}}}}
            """#)
        }
        let me = try await provider.me(accessToken: "the-jwt")
        XCTAssertEqual(me.principal.id, "sub-1")
        XCTAssertEqual(me.principal.kind, .user)
        XCTAssertEqual(me.principal.email, "dev@example.com")
        XCTAssertEqual(me.principal.organization, "65f1")
        XCTAssertEqual(me.principal.scopes, ["product:polymorph:viewer"])
        XCTAssertEqual(me.principal.claims["plan"], "42")
        XCTAssertTrue(me.federation.allows(product: "polymorph", role: "viewer"))
    }

    func testCheckAccessBuildsQueryAndDecodes() async throws {
        StubURLProtocol.handler = { request in
            let components = URLComponents(url: request.url!, resolvingAgainstBaseURL: true)!
            XCTAssertEqual(components.path, "/api/v1/identity/access/check")
            let names = Set(components.queryItems!.map(\.name))
            XCTAssertEqual(names, ["product", "role"])
            return ok(request.url!, #"{"allowed":true,"checks":{},"requested":{}}"#)
        }
        let allowed = try await provider.checkAccess(accessToken: "t", product: "polymorph", role: "viewer")
        XCTAssertTrue(allowed)
    }

    func testCheckAccessRequiresACriterion() async {
        do {
            _ = try await provider.checkAccess(accessToken: "t")
            XCTFail("expected notConfigured")
        } catch {
            guard case IdentityError.notConfigured = error else { return XCTFail("\(error)") }
        }
    }

    func testIntrospectActiveAgent() async throws {
        StubURLProtocol.handler = { request in
            XCTAssertEqual(request.url?.path, "/api/v1/auth/agent/introspect")
            XCTAssertEqual(request.httpMethod, "POST")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer sk_p1_ag_x")
            return ok(request.url!, #"""
            {"active":true,"sub":"agent:syw-triage-backend","agent_id":"syw-triage-backend",
             "organisation_id":"65f1","organisation_slug":"greenvolt",
             "scopes":["product:polymorph:viewer","mcp:tools/call:knowledge_search"],
             "scope":"product:polymorph:viewer mcp:tools/call:knowledge_search",
             "exp":4102444800,"expires_at":"2100-01-01T00:00:00Z","token_source":"agent_api_tokens"}
            """#)
        }
        let introspection = try await provider.introspectAgent(token: "sk_p1_ag_x")
        XCTAssertTrue(introspection.active)
        XCTAssertEqual(introspection.agentID, "syw-triage-backend")
        XCTAssertEqual(introspection.scopes.count, 2)
        XCTAssertNotNil(introspection.expiresAt)

        let principal = try XCTUnwrap(introspection.principal)
        XCTAssertEqual(principal.kind, .agent)
        XCTAssertEqual(principal.id, "agent:syw-triage-backend")
        XCTAssertEqual(principal.organization, "greenvolt")
        XCTAssertEqual(principal.accessScopes.first, .product(name: "polymorph", role: "viewer"))
    }

    func testInactiveAgentIsNotAnErrorButPrincipalThrows() async throws {
        StubURLProtocol.handler = { request in ok(request.url!, #"{"active":false}"#) }
        let introspection = try await provider.introspectAgent(token: "sk_p1_ag_revoked")
        XCTAssertFalse(introspection.active)
        XCTAssertNil(introspection.principal)

        do {
            _ = try await provider.agentPrincipal(token: "sk_p1_ag_revoked")
            XCTFail("expected unauthenticated")
        } catch {
            guard case IdentityError.unauthenticated = error else { return XCTFail("\(error)") }
        }
    }
}

// MARK: - Store

final class IdentityStoreTests: XCTestCase {
    private func sampleSession(access: String = "at") -> IdentitySession {
        IdentitySession(
            provider: "p1-identity",
            principal: IdentityPrincipal(id: "sub-1", kind: .user, email: "dev@example.com"),
            tokens: TokenSet(accessToken: access, refreshToken: "rt")
        )
    }

    func testSaveLoadClearRoundTrip() async throws {
        let store = IdentityStore(storage: InMemoryIdentityStorage())
        let empty = try await store.session()
        XCTAssertNil(empty)

        let session = sampleSession()
        try await store.save(session)
        let loaded = try await store.session()
        XCTAssertEqual(loaded, session)

        try await store.clear()
        let cleared = try await store.session()
        XCTAssertNil(cleared)
    }

    func testAccountsAreIndependent() async throws {
        let store = IdentityStore(storage: InMemoryIdentityStorage())
        try await store.save(sampleSession(access: "user-at"), account: "user")
        var agent = sampleSession(access: "sk_p1_ag_x")
        agent.principal = IdentityPrincipal(id: "agent:a1", kind: .agent)
        try await store.save(agent, account: "agent")

        let user = try await store.session(account: "user")
        let agentBack = try await store.session(account: "agent")
        XCTAssertEqual(user?.tokens.accessToken, "user-at")
        XCTAssertEqual(agentBack?.principal.kind, .agent)
    }

    func testUpdateTokensMergesAndKeepsRefreshToken() async throws {
        let store = IdentityStore(storage: InMemoryIdentityStorage())
        try await store.save(sampleSession())
        let updated = try await store.updateTokens(TokenSet(accessToken: "at2", expiresAt: Date().addingTimeInterval(3600)))
        XCTAssertEqual(updated?.tokens.accessToken, "at2")
        XCTAssertEqual(updated?.tokens.refreshToken, "rt", "refresh survives a token update")

        let missing = try await store.updateTokens(TokenSet(accessToken: "x"), account: "nobody")
        XCTAssertNil(missing)
    }
}
