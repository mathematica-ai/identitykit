import Foundation

/// One SSO / identity provider — an OIDC issuer the flows can discover
/// endpoints from. **P1-Identity** is the first-party provider; the rest of
/// the directory covers the market so an app can offer "sign in with your
/// company IdP" against whichever one the customer runs.
///
/// ```swift
/// let provider = SSOProvider.okta(domain: "acme.okta.com")
/// let config = try await OIDCConfiguration.discover(for: provider)
/// ```
public struct SSOProvider: Sendable, Equatable, Hashable, Identifiable {
    /// Stable slug (e.g. `"p1-identity"`, `"okta"`).
    public let id: String
    /// Display name for pickers.
    public let name: String
    /// OIDC issuer. Discovery lives at `<issuer>/.well-known/openid-configuration`.
    public let issuer: URL

    public init(id: String, name: String, issuer: URL) {
        self.id = id
        self.name = name
        self.issuer = issuer
    }

    /// OIDC discovery document URL for this issuer.
    public var discoveryURL: URL {
        issuer
            .appendingPathComponent(".well-known")
            .appendingPathComponent("openid-configuration")
    }

    // MARK: - First-party

    /// **P1-Identity** — the federation identity plane served by sublime-go
    /// (`/api/v1/identity/*`, agent introspection, access checks). Sign-in and
    /// agent flows go through ``SublimeIdentityProvider`` rather than generic
    /// OIDC discovery; this entry exists so P1-Identity sits in the same
    /// directory as every other provider.
    public static func p1Identity(
        baseURL: URL = URL(string: "https://api-sublime.mathematica.ai")!
    ) -> SSOProvider {
        SSOProvider(id: "p1-identity", name: "P1-Identity", issuer: baseURL)
    }

    // MARK: - Market directory (OIDC issuers)

    /// Okta — `https://<domain>/oauth2/<authorizationServer>`.
    public static func okta(domain: String, authorizationServer: String = "default") -> SSOProvider {
        SSOProvider(id: "okta", name: "Okta", issuer: https(domain, path: "/oauth2/\(authorizationServer)"))
    }

    /// Auth0 (Okta Customer Identity) — `https://<domain>`.
    public static func auth0(domain: String) -> SSOProvider {
        SSOProvider(id: "auth0", name: "Auth0", issuer: https(domain))
    }

    /// Microsoft Entra ID (formerly Azure AD) — tenant GUID, verified domain,
    /// or `common` / `organizations` / `consumers`.
    public static func microsoftEntraID(tenant: String = "common") -> SSOProvider {
        SSOProvider(
            id: "microsoft-entra-id", name: "Microsoft Entra ID",
            issuer: https("login.microsoftonline.com", path: "/\(tenant)/v2.0")
        )
    }

    /// Google Identity / Google Workspace.
    public static var google: SSOProvider {
        SSOProvider(id: "google", name: "Google", issuer: https("accounts.google.com"))
    }

    /// Sign in with Apple.
    public static var signInWithApple: SSOProvider {
        SSOProvider(id: "apple", name: "Sign in with Apple", issuer: https("appleid.apple.com"))
    }

    /// AWS Cognito user pool — the issuer Cognito JWTs carry.
    public static func awsCognito(region: String, userPoolID: String) -> SSOProvider {
        SSOProvider(
            id: "aws-cognito", name: "AWS Cognito",
            issuer: https("cognito-idp.\(region).amazonaws.com", path: "/\(userPoolID)")
        )
    }

    /// Ping Identity (PingOne) — `https://auth.pingone.com/<environmentID>/as`.
    public static func pingOne(environmentID: String) -> SSOProvider {
        SSOProvider(
            id: "ping-identity", name: "Ping Identity",
            issuer: https("auth.pingone.com", path: "/\(environmentID)/as")
        )
    }

    /// OneLogin (One Identity) — `https://<subdomain>.onelogin.com/oidc/2`.
    public static func oneLogin(subdomain: String) -> SSOProvider {
        SSOProvider(
            id: "onelogin", name: "OneLogin",
            issuer: https("\(subdomain).onelogin.com", path: "/oidc/2")
        )
    }

    /// JumpCloud — single global issuer.
    public static var jumpCloud: SSOProvider {
        SSOProvider(id: "jumpcloud", name: "JumpCloud", issuer: https("oauth.id.jumpcloud.com"))
    }

    /// Keycloak (open source) — `<baseURL>/realms/<realm>`.
    public static func keycloak(baseURL: URL, realm: String) -> SSOProvider {
        SSOProvider(
            id: "keycloak", name: "Keycloak",
            issuer: baseURL.appendingPathComponent("realms").appendingPathComponent(realm)
        )
    }

    /// CyberArk Identity — `https://<tenant>.id.cyberark.cloud`.
    public static func cyberArk(tenant: String) -> SSOProvider {
        SSOProvider(id: "cyberark", name: "CyberArk Identity", issuer: https("\(tenant).id.cyberark.cloud"))
    }

    /// IBM Security Verify — `https://<tenant>.verify.ibm.com/oidc/endpoint/default`.
    public static func ibmVerify(tenant: String) -> SSOProvider {
        SSOProvider(
            id: "ibm-verify", name: "IBM Security Verify",
            issuer: https("\(tenant).verify.ibm.com", path: "/oidc/endpoint/default")
        )
    }

    /// FusionAuth (self-hosted or cloud) — the deployment base URL.
    public static func fusionAuth(baseURL: URL) -> SSOProvider {
        SSOProvider(id: "fusionauth", name: "FusionAuth", issuer: baseURL)
    }

    /// authentik (open source) — `<baseURL>/application/o/<applicationSlug>`.
    public static func authentik(baseURL: URL, applicationSlug: String) -> SSOProvider {
        SSOProvider(
            id: "authentik", name: "authentik",
            issuer: baseURL
                .appendingPathComponent("application")
                .appendingPathComponent("o")
                .appendingPathComponent(applicationSlug)
        )
    }

    /// ZITADEL (open source) — the instance domain.
    public static func zitadel(domain: String) -> SSOProvider {
        SSOProvider(id: "zitadel", name: "ZITADEL", issuer: https(domain))
    }

    /// WorkOS AuthKit — the AuthKit domain of the environment.
    public static func workOS(authKitDomain: String) -> SSOProvider {
        SSOProvider(id: "workos", name: "WorkOS", issuer: https(authKitDomain))
    }

    /// GitLab (gitlab.com or self-managed).
    public static func gitLab(baseURL: URL = URL(string: "https://gitlab.com")!) -> SSOProvider {
        SSOProvider(id: "gitlab", name: "GitLab", issuer: baseURL)
    }

    /// Salesforce — `https://<myDomain>.my.salesforce.com`.
    public static func salesforce(myDomain: String) -> SSOProvider {
        SSOProvider(id: "salesforce", name: "Salesforce", issuer: https("\(myDomain).my.salesforce.com"))
    }

    private static func https(_ host: String, path: String = "") -> URL {
        let trimmed = host
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "http://", with: "")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        guard let url = URL(string: "https://\(trimmed)\(path)") else {
            preconditionFailure("SSOProvider: invalid host \(host)")
        }
        return url
    }
}
