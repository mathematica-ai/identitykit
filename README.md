# IdentityKit

> Identify **users and agents running on-device** and grant them access to your federation features.

A small, dependency-free Swift package for SSO sign-in (OIDC + PKCE, device flow), on-device session storage (Keychain), and the P1-Identity federation plane: who is this principal, which orgs/products may it touch, and is this agent token still good. Pairs with [KnowledgeKit](https://github.com/mathematica-ai/knowledgekit) and [FlowKit](https://github.com/mathematica-ai/flowkit), but depends on nothing.

> Built & tested on Swift 6.4 / Xcode 26. 35 tests, no external dependencies.

## Why

A device now runs two kinds of principals: the **human** who signed in, and the **agents** acting on their behalf (background daemons, on-device LLM flows, automations). Both need identity before they touch federation features — and the privileged identity-backend credentials must never ship in an app binary. IdentityKit is built around that constraint: users hold their own short-lived tokens (1 h access / 30 d refresh), agents hold narrow `sk_p1_ag_` bearers whose scopes live server-side on the agent's durable identity — rotating a credential never changes what the agent may do.

## Install

This package is public. Add it **directly** from GitHub — no local path, vendor
copy, or SSH host alias.

| | |
|--|--|
| **SPM URL** | `https://github.com/mathematica-ai/identitykit.git` |
| **Browse** | https://github.com/mathematica-ai/identitykit |
| **Product** | `IdentityKit` (package identity is the repo name `identitykit`) |
| **Pin today** | branch `main` — there are **no version tags yet** |

The URL without `.git` is the same repo. Xcode / SwiftPM wants the `.git` form.

**Xcode:** File → Add Package Dependencies → paste the SPM URL → dependency
rule **Branch** `main` → add the **IdentityKit** library to your app target.

**Package.swift (works today):**

```swift
.package(url: "https://github.com/mathematica-ai/identitykit.git", branch: "main"),
// target dependency:
.product(name: "IdentityKit", package: "identitykit")
```

`from: "0.1.0"` will resolve once this repo tags `0.1.0`. Until then a version
requirement fails.

**Already consuming:** [p1-314-ios-app](https://github.com/mathematica-ai/p1-314-ios-app)
pins this package on `main` (see its `docs/IDENTITY.md`).

**Local path (no git):** `.package(path: "../identitykit")` then the same
`.product(name: "IdentityKit", package: "identitykit")`.

## Use

```swift
import IdentityKit

let identity = SublimeIdentityProvider()            // P1-Identity plane
let store = IdentityStore()                         // Keychain-backed

// Sign the user in (email/password; Google/Apple relay also available).
let tokens = try await identity.login(email: email, password: password)
let me = try await identity.me(accessToken: tokens.accessToken)
try await store.save(IdentitySession(
    provider: "p1-identity", principal: me.principal, tokens: tokens
))

// Gate a federation feature (server-authoritative).
if try await identity.checkAccess(
    accessToken: tokens.accessToken, product: "polymorph", role: "viewer"
) {
    // …
}

// Identify an agent running on this device from its bearer token.
let agent = try await identity.agentPrincipal(token: agentToken)   // sk_p1_ag_…
agent.accessScopes.contains(.mcpTool(name: "knowledge_search"))    // what it may call
```

### SSO providers

`SSOProvider` is the issuer directory — **P1-Identity** first-party, plus the market so an app can offer "sign in with your company IdP" against whichever one the customer runs. Every entry resolves to an OIDC discovery URL for the flows below.

| Provider | Factory |
|---|---|
| **P1-Identity** (first-party) | `.p1Identity()` |
| Okta | `.okta(domain:)` |
| Auth0 (Okta CIC) | `.auth0(domain:)` |
| Microsoft Entra ID (Azure AD) | `.microsoftEntraID(tenant:)` |
| Google / Google Workspace | `.google` |
| Sign in with Apple | `.signInWithApple` |
| AWS Cognito | `.awsCognito(region:userPoolID:)` |
| Ping Identity (PingOne) | `.pingOne(environmentID:)` |
| OneLogin (One Identity) | `.oneLogin(subdomain:)` |
| JumpCloud | `.jumpCloud` |
| Keycloak (open source) | `.keycloak(baseURL:realm:)` |
| CyberArk Identity | `.cyberArk(tenant:)` |
| IBM Security Verify | `.ibmVerify(tenant:)` |
| FusionAuth | `.fusionAuth(baseURL:)` |
| authentik (open source) | `.authentik(baseURL:applicationSlug:)` |
| ZITADEL (open source) | `.zitadel(domain:)` |
| WorkOS (AuthKit) | `.workOS(authKitDomain:)` |
| GitLab | `.gitLab(baseURL:)` |
| Salesforce | `.salesforce(myDomain:)` |

Anything not listed: `SSOProvider(id:name:issuer:)` takes any OIDC issuer. SAML-only IdPs federate behind one of these OIDC front doors.

### Flows

| Flow | When to use |
|---|---|
| `AuthorizationCodeFlow` | Users on devices with a browser. OIDC code + PKCE (S256), UI-agnostic — the app owns the `ASWebAuthenticationSession` and hands the callback URL back. No client secret, ever. |
| `DeviceCodeFlow` | **Agents and headless/limited-UI devices** (daemons, tvOS, CLIs) — RFC 8628: show `userCode`, human approves elsewhere, `waitForTokens` polls. |
| `SublimeIdentityProvider` | The P1-Identity plane directly: email/password login, the Google/Apple relay (`initiateOAuth` → browser → `pollOAuth`), native token exchange, refresh. |

```swift
let config = try await OIDCConfiguration.discover(for: .okta(domain: "acme.okta.com"))
let flow = AuthorizationCodeFlow(
    configuration: config, clientID: "my-app",
    redirectURI: URL(string: "myapp://auth/callback")!
)
let pkce = PKCE(); let state = PKCE.state()
// present flow.authorizationURL(pkce: pkce, state: state), receive `callback`…
let code = try AuthorizationCodeFlow.code(fromCallback: callback, expectedState: state)
let tokens = try await flow.exchange(code: code, pkce: pkce)
```

## Agents on device

Agents authenticate with `sk_p1_ag_` bearer tokens (validated by shape — `TokenShape(of:)` mirrors the server's dispatch). Introspection is RFC 7662-shaped and self-authenticating: the token being checked *is* the Authorization header, no shared secret involved.

```swift
let introspection = try await identity.introspectAgent(token: agentToken)
guard introspection.active, let principal = introspection.principal else { /* re-issue */ }
```

Scopes come back in the federation grammar and parse with `AccessScope`:

| Scope | Meaning |
|---|---|
| `suite:<role>` / `product:<name>:<role>` / `org:<id>:<role>` | Coarse grants — same grammar as user groups, so gates treat humans and machines identically. |
| `mcp:tools/call:<tool>` | Agent may call this MCP tool. |
| `api:process:run:<workflowRef>` | Agent may run this workflow. |
| `db:<name>` | Agent may touch this database via the gateway. |
| `<family>:*` | Unrestricted within a family. No scopes of a family = unrestricted; one or more = strict allowlist. |

## Federation

`FederationProfile` is the compiled access profile (suite roles, per-product roles, per-org roles) from `GET /identity/federation`. Local checks (`profile.allows(product:role:)`) are UI hints; `checkAccess` asks the server, which is the authority.

## Model

```swift
struct IdentityPrincipal: Codable, Sendable, Identifiable {
    let id: String            // IdP sub | "agent:<agentId>" | "org:<orgId>"
    var kind: Kind            // .user | .agent | .organization
    var email: String?
    var displayName: String?
    var organization: String?
    var scopes: [String]      // federation grammar — parse with AccessScope
    var claims: [String: String]
}
```

`IdentityStore` is an `actor` (race-free session cache) persisting to the **Keychain** by default (`kSecClassGenericPassword`, after-first-unlock); `TokenSet.merging` keeps the refresh token across refreshes that omit it. Wire quirk handled for you: `expires_in` arrives as a string on the OAuth relay endpoints and as a number on the identity endpoints.

## Security note

IdentityKit deliberately has no notion of privileged identity-backend credentials — no admin API keys, no client secrets (public clients prove possession with PKCE instead). Tokens live in the Keychain, never in files. JWT claims are decoded **unverified** for display/expiry only; authorization decisions belong to the server (`checkAccess`, `introspectAgent`).

Wire contracts for `SublimeIdentityProvider`: [docs/identity-endpoints.md](docs/identity-endpoints.md).

## License

[Apache License 2.0](LICENSE). IdentityKit is unofficial and not affiliated with the identity providers listed above — see [NOTICE](NOTICE).
