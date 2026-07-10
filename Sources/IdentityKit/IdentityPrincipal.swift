import Foundation

/// Who (or what) is authenticated on this device. A principal is either a
/// human **user** (subject = the IdP subject, e.g. a Cognito `sub`), an
/// **agent** (subject = `agent:<agentId>`, minted from an `sk_p1_ag_` bearer),
/// or an **organization** machine principal (subject = `org:<orgId>`).
///
/// The same access grammar applies to all three, so federation gates behave
/// identically for humans and machines — see ``AccessScope``.
public struct IdentityPrincipal: Codable, Sendable, Equatable, Identifiable {
    public enum Kind: String, Codable, Sendable {
        case user
        case agent
        case organization
    }

    /// The subject: an IdP `sub` for users, `agent:<agentId>` for agents,
    /// `org:<orgId>` for organization tokens.
    public let id: String
    public var kind: Kind
    public var email: String?
    public var displayName: String?
    /// Organization slug or canonical id this principal is pinned to, if any.
    public var organization: String?
    /// Access grants in the federation grammar (`suite:<role>`,
    /// `product:<name>:<role>`, `org:<id>:<role>`, plus fine-grained agent
    /// scopes). Parse individual entries with ``AccessScope``.
    public var scopes: [String]
    /// Extra claims from the token or introspection, string-coerced.
    public var claims: [String: String]

    public init(
        id: String,
        kind: Kind,
        email: String? = nil,
        displayName: String? = nil,
        organization: String? = nil,
        scopes: [String] = [],
        claims: [String: String] = [:]
    ) {
        self.id = id
        self.kind = kind
        self.email = email
        self.displayName = displayName
        self.organization = organization
        self.scopes = scopes
        self.claims = claims
    }

    /// Parsed view of ``scopes``.
    public var accessScopes: [AccessScope] { scopes.map(AccessScope.init) }
}
