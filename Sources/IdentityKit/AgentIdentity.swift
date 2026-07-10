import Foundation

/// Result of introspecting an agent bearer token (`sk_p1_ag_…`) against
/// `POST /api/v1/auth/agent/introspect` — RFC 7662-shaped. `active == false`
/// means invalid, expired, revoked, or not an agent token; every other field
/// is absent in that case.
///
/// Agent scopes live on the durable agent identity, not the token, so
/// rotating a credential never changes what the agent may do.
public struct AgentIntrospection: Sendable, Equatable {
    public let active: Bool
    /// `agent:<agentId>` when active.
    public let subject: String?
    public let agentID: String?
    public let organizationID: String?
    public let organizationSlug: String?
    /// Grants in the federation grammar — parse with ``AccessScope``.
    public let scopes: [String]
    public let expiresAt: Date?

    public init(
        active: Bool,
        subject: String? = nil,
        agentID: String? = nil,
        organizationID: String? = nil,
        organizationSlug: String? = nil,
        scopes: [String] = [],
        expiresAt: Date? = nil
    ) {
        self.active = active
        self.subject = subject
        self.agentID = agentID
        self.organizationID = organizationID
        self.organizationSlug = organizationSlug
        self.scopes = scopes
        self.expiresAt = expiresAt
    }

    /// An active introspection as a principal (`kind: .agent`); `nil` when
    /// inactive.
    public var principal: IdentityPrincipal? {
        guard active, let subject else { return nil }
        return IdentityPrincipal(
            id: subject,
            kind: .agent,
            organization: organizationSlug ?? organizationID,
            scopes: scopes,
            claims: agentID.map { ["agent_id": $0] } ?? [:]
        )
    }
}

// MARK: - Wire decoding

extension AgentIntrospection: Decodable {
    enum CodingKeys: String, CodingKey {
        case active
        case subject = "sub"
        case agentID = "agent_id"
        case organizationID = "organisation_id"
        case organizationSlug = "organisation_slug"
        case scopes
        case scope
        case exp
        case expiresAt = "expires_at"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        active = try container.decodeIfPresent(Bool.self, forKey: .active) ?? false
        subject = try container.decodeIfPresent(String.self, forKey: .subject)
        agentID = try container.decodeIfPresent(String.self, forKey: .agentID)
        organizationID = try container.decodeIfPresent(String.self, forKey: .organizationID)
        organizationSlug = try container.decodeIfPresent(String.self, forKey: .organizationSlug)

        if let list = try container.decodeIfPresent([String].self, forKey: .scopes) {
            scopes = list
        } else if let joined = try container.decodeIfPresent(String.self, forKey: .scope) {
            scopes = joined.split(separator: " ").map(String.init)
        } else {
            scopes = []
        }

        if let rfc3339 = try container.decodeIfPresent(String.self, forKey: .expiresAt),
           let date = RFC3339.date(from: rfc3339) {
            expiresAt = date
        } else if let unix = try container.decodeIfPresent(Double.self, forKey: .exp) {
            expiresAt = Date(timeIntervalSince1970: unix)
        } else {
            expiresAt = nil
        }
    }
}
