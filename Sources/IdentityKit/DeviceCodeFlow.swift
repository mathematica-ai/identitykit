import Foundation

/// RFC 8628 device-authorization flow — how **agents and headless/limited-UI
/// devices** (daemons, tvOS, CLI tools) obtain user-approved tokens without a
/// browser of their own. The device shows `userCode` + `verificationURI`, the
/// human approves on another device, ``waitForTokens(_:)`` polls until grant.
///
/// Requires the issuer to advertise `device_authorization_endpoint` in
/// discovery; ``start()`` throws ``IdentityError/notConfigured(_:)`` otherwise.
public struct DeviceCodeFlow: Sendable {
    public struct DeviceAuthorization: Sendable, Equatable {
        public let deviceCode: String
        /// Short code the human types on the verification page.
        public let userCode: String
        public let verificationURI: URL
        /// URI with the code pre-filled, when the issuer provides one (QR it).
        public let verificationURIComplete: URL?
        public let expiresAt: Date
        /// Seconds between polls (issuer-mandated; 5 s default).
        public let interval: TimeInterval
    }

    public let configuration: OIDCConfiguration
    public let clientID: String
    public let scopes: [String]
    public let session: URLSession

    public init(
        configuration: OIDCConfiguration,
        clientID: String,
        scopes: [String] = ["openid", "profile", "email"],
        session: URLSession = .shared
    ) {
        self.configuration = configuration
        self.clientID = clientID
        self.scopes = scopes
        self.session = session
    }

    /// Ask the issuer for a device + user code pair to display.
    public func start() async throws -> DeviceAuthorization {
        guard let endpoint = configuration.deviceAuthorizationEndpoint else {
            throw IdentityError.notConfigured("issuer does not advertise device_authorization_endpoint")
        }
        let request = HTTP.formRequest(url: endpoint, fields: [
            ("client_id", clientID),
            ("scope", scopes.joined(separator: " ")),
        ])
        let (data, response) = try await session.data(for: request)
        try HTTP.check(response, data)
        do {
            return try JSONDecoder().decode(DeviceAuthorizationDTO.self, from: data).asAuthorization()
        } catch let error as IdentityError {
            throw error
        } catch {
            throw IdentityError.decoding("device authorization response: \(error.localizedDescription)")
        }
    }

    /// One poll of the token endpoint. `nil` while the human hasn't approved
    /// yet; throws ``IdentityError/unauthenticated(_:)`` on denial or expiry.
    public func poll(_ authorization: DeviceAuthorization) async throws -> TokenSet? {
        switch try await pollOnce(authorization) {
        case .granted(let tokens): return tokens
        case .pending, .slowDown: return nil
        }
    }

    /// Poll until the human approves, the code expires, or access is denied.
    /// Honors the issuer's `interval` and `slow_down` back-pressure.
    public func waitForTokens(_ authorization: DeviceAuthorization) async throws -> TokenSet {
        var interval = max(authorization.interval, 1)
        while Date() < authorization.expiresAt {
            try await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
            switch try await pollOnce(authorization) {
            case .granted(let tokens): return tokens
            case .slowDown: interval += 5
            case .pending: break
            }
        }
        throw IdentityError.unauthenticated("device code expired before approval")
    }

    private enum PollOutcome {
        case granted(TokenSet)
        case pending
        case slowDown
    }

    private func pollOnce(_ authorization: DeviceAuthorization) async throws -> PollOutcome {
        let request = HTTP.formRequest(url: configuration.tokenEndpoint, fields: [
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", authorization.deviceCode),
            ("client_id", clientID),
        ])
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 200

        if (200 ..< 300).contains(status) {
            do {
                return .granted(try JSONDecoder().decode(TokenResponseDTO.self, from: data).asTokenSet())
            } catch {
                throw IdentityError.decoding("device token response: \(error.localizedDescription)")
            }
        }

        // RFC 8628 §3.5: errors come back as 4xx with an `error` code.
        struct OAuthErrorDTO: Decodable { let error: String?; let errorDescription: String?
            enum CodingKeys: String, CodingKey { case error; case errorDescription = "error_description" }
        }
        let oauthError = (try? JSONDecoder().decode(OAuthErrorDTO.self, from: data))?.error
        switch oauthError {
        case "authorization_pending": return .pending
        case "slow_down": return .slowDown
        case "expired_token": throw IdentityError.unauthenticated("device code expired before approval")
        case "access_denied": throw IdentityError.unauthenticated("user denied the device authorization")
        default:
            throw IdentityError.http(status: status, body: String(data: data, encoding: .utf8) ?? "")
        }
    }
}

// MARK: - Wire decoding

private struct DeviceAuthorizationDTO: Decodable {
    let deviceCode: String
    let userCode: String
    let verificationURI: String
    let verificationURIComplete: String?
    let expiresIn: Double
    let interval: Double?

    enum CodingKeys: String, CodingKey {
        case deviceCode = "device_code"
        case userCode = "user_code"
        case verificationURI = "verification_uri"
        case verificationURIComplete = "verification_uri_complete"
        case expiresIn = "expires_in"
        case interval
    }

    func asAuthorization(now: Date = Date()) throws -> DeviceCodeFlow.DeviceAuthorization {
        guard let uri = URL(string: verificationURI) else {
            throw IdentityError.decoding("invalid verification_uri")
        }
        return DeviceCodeFlow.DeviceAuthorization(
            deviceCode: deviceCode,
            userCode: userCode,
            verificationURI: uri,
            verificationURIComplete: verificationURIComplete.flatMap(URL.init(string:)),
            expiresAt: now.addingTimeInterval(expiresIn),
            interval: interval ?? 5
        )
    }
}
