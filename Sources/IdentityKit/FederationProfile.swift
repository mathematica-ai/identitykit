import Foundation

/// The normalized federation access profile the identity service compiles
/// from a principal's groups, claims, or agent scopes: suite-wide roles,
/// per-product roles, and per-organization roles. Returned by
/// `GET /api/v1/identity/federation` (and inside `/identity/me`).
///
/// Local checks (``allows(product:role:)``) are a convenience for UI gating —
/// the server re-checks on every call, so treat these as hints, not security.
public struct FederationProfile: Codable, Sendable, Equatable {
    public var suiteRoles: [String]
    /// Product name → roles held in that product.
    public var products: [String: [String]]
    /// Organization id → roles held in that organization.
    public var organizations: [String: [String]]

    public init(
        suiteRoles: [String] = [],
        products: [String: [String]] = [:],
        organizations: [String: [String]] = [:]
    ) {
        self.suiteRoles = suiteRoles
        self.products = products
        self.organizations = organizations
    }

    public func hasSuiteRole(_ role: String) -> Bool {
        suiteRoles.contains(role)
    }

    /// `true` when the profile grants `role` in `product` (or `suite:admin`,
    /// which bypasses product gates server-side).
    public func allows(product: String, role: String) -> Bool {
        if hasSuiteRole("admin") { return true }
        return products[product]?.contains(role) ?? false
    }

    public func allows(organization: String, role: String) -> Bool {
        if hasSuiteRole("admin") { return true }
        return organizations[organization]?.contains(role) ?? false
    }

    // MARK: - Tolerant wire decoding

    enum CodingKeys: String, CodingKey {
        case suiteRoles = "suite_roles"
        case products
        case organizations
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        suiteRoles = try container.decodeIfPresent([String].self, forKey: .suiteRoles) ?? []
        products = try Self.roleMap(container, key: .products)
        organizations = try Self.roleMap(container, key: .organizations)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(suiteRoles, forKey: .suiteRoles)
        try container.encode(products, forKey: .products)
        try container.encode(organizations, forKey: .organizations)
    }

    /// Accepts both `{"name": ["role"]}` and `{"name": {"roles": ["role"]}}`.
    private static func roleMap(
        _ container: KeyedDecodingContainer<CodingKeys>, key: CodingKeys
    ) throws -> [String: [String]] {
        guard let raw = try container.decodeIfPresent([String: RoleSet].self, forKey: key) else { return [:] }
        return raw.mapValues(\.roles)
    }

    private struct RoleSet: Decodable {
        let roles: [String]

        init(from decoder: Decoder) throws {
            let single = try decoder.singleValueContainer()
            if let list = try? single.decode([String].self) {
                roles = list
            } else if let object = try? single.decode(Wrapped.self) {
                roles = object.roles ?? []
            } else {
                roles = []
            }
        }

        private struct Wrapped: Decodable { let roles: [String]? }
    }
}
