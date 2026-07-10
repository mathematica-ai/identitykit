import CryptoKit
import Foundation

/// RFC 7636 Proof Key for Code Exchange — always S256. Generate one per
/// authorization attempt, send ``codeChallenge`` on the authorize request and
/// ``codeVerifier`` on the token exchange.
public struct PKCE: Sendable, Equatable {
    public let codeVerifier: String
    public let codeChallenge: String
    public let method = "S256"

    /// Fresh verifier (64 chars from the RFC 7636 unreserved set) and its
    /// S256 challenge.
    public init() {
        self.init(codeVerifier: Self.randomString(count: 64))
    }

    /// Build from a known verifier (deterministic tests, resumed flows).
    public init(codeVerifier: String) {
        self.codeVerifier = codeVerifier
        let digest = SHA256.hash(data: Data(codeVerifier.utf8))
        self.codeChallenge = Data(digest).base64URLEncodedString()
    }

    /// Random `state`/`nonce` value for authorize requests.
    public static func state(count: Int = 32) -> String {
        randomString(count: count)
    }

    private static func randomString(count: Int) -> String {
        let unreserved = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        var generator = SystemRandomNumberGenerator()
        return String((0 ..< count).map { _ in unreserved.randomElement(using: &generator)! })
    }
}
