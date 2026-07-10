import Foundation

/// One grant in the federation access grammar. Coarse scopes reuse the
/// group grammar (`suite:<role>`, `product:<name>:<role>`, `org:<id>:<role>`)
/// so user groups and agent scopes gate identically. Fine-grained agent
/// families narrow what a token may touch — family-presence semantics: no
/// scopes of a family means unrestricted, one or more means strict allowlist.
///
/// ```swift
/// AccessScope("product:polymorph:viewer")   // .product(name: "polymorph", role: "viewer")
/// AccessScope("mcp:tools/call:knowledge_search")
/// AccessScope("db:*")                       // .wildcard(family: "db")
/// ```
public enum AccessScope: Sendable, Equatable, Hashable {
    /// `suite:<role>` — suite-wide role (e.g. `suite:admin`).
    case suite(role: String)
    /// `product:<name>:<role>` — role within one product.
    case product(name: String, role: String)
    /// `org:<id>:<role>` — role within one organization.
    case organization(id: String, role: String)
    /// `mcp:tools/call:<tool>` — agent may call this MCP tool.
    case mcpTool(name: String)
    /// `api:process:run:<workflowRef>` — agent may run this workflow.
    case processRun(workflowRef: String)
    /// `db:<name>` — agent may touch this database via the gateway.
    case database(name: String)
    /// `<family>:*` — unrestricted within a fine-grained family.
    case wildcard(family: String)
    /// Anything the grammar above does not cover — preserved verbatim.
    case raw(String)

    public init(_ string: String) {
        let parts = string.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        switch parts.count {
        case 2 where parts[1] == "*":
            self = .wildcard(family: parts[0])
        case 2 where parts[0] == "suite":
            self = .suite(role: parts[1])
        case 2 where parts[0] == "db":
            self = .database(name: parts[1])
        case 3 where parts[0] == "product":
            self = .product(name: parts[1], role: parts[2])
        case 3 where parts[0] == "org":
            self = .organization(id: parts[1], role: parts[2])
        case 3 where parts[0] == "mcp" && parts[1] == "tools/call":
            self = .mcpTool(name: parts[2])
        case 4 where parts[0] == "api" && parts[1] == "process" && parts[2] == "run":
            self = .processRun(workflowRef: parts[3])
        default:
            self = .raw(string)
        }
    }

    /// The wire form — `AccessScope(scope.rawValue) == scope` for every case.
    public var rawValue: String {
        switch self {
        case .suite(let role): return "suite:\(role)"
        case .product(let name, let role): return "product:\(name):\(role)"
        case .organization(let id, let role): return "org:\(id):\(role)"
        case .mcpTool(let name): return "mcp:tools/call:\(name)"
        case .processRun(let ref): return "api:process:run:\(ref)"
        case .database(let name): return "db:\(name)"
        case .wildcard(let family): return "\(family):*"
        case .raw(let string): return string
        }
    }
}
