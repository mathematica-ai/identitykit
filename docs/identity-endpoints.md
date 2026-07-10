# P1-Identity wire contracts

The endpoint contracts `SublimeIdentityProvider` is generated against. Base URL
defaults to `https://api-sublime.mathematica.ai`; every call sends
`Authorization: Bearer <token>` unless noted.

## Token shapes

The server dispatches a bearer by **shape**, not by header (`TokenShape(of:)`
mirrors this):

| Shape | Prefix / form | Validator |
|---|---|---|
| JWT | three dot-separated base64url segments | Cognito JWKS (or legacy HMAC) |
| Agent key | `sk_p1_ag_…` (legacy `sk_ag_…`) | agent registry + bcrypt, expiry required |
| Org/project key | `sk_p1_…` | org token registry, no expiry |
| Opaque | anything else | server decides |

Agent prefixes must be checked **before** the org prefix — `sk_p1_ag_` also
matches `sk_p1_`.

## User sign-in

### `POST /api/v1/identity/login` (rate-limited 10/min/IP)

```json
{"email": "…", "password": "…"}
```

200 → `{"access_token","id_token","refresh_token","expires_in": 3600, "token_type":"Bearer"}`
(`expires_in` is a **number** here) or `{"challenge": "…"}` (MFA / forced
password change — finish in the hosted UI). 401 carries
`{"error","code":"invalid_credentials"}`.

### `POST /api/v1/identity/refresh`

`{"refresh_token": "…"}` → same token shape, **no** `refresh_token` in the
response — the client keeps the original (`TokenSet.merging` does this).

## OAuth relay (Google / Apple)

### `POST /api/v1/auth/oauth/initiate`

`{"provider":"google"|"apple", "redirect_uri"?, "client_id"?}` →
`{"auth_url","state","session_id","expires_at"}` (state is always minted
server-side, 10-min TTL; PKCE is handled server-side too).

### `GET /api/v1/auth/oauth/poll/:session_id`

Always 200, discriminated by `"status"`: `pending` | `completed` (token fields
inline, `expires_in` is a **string** `"3600"`, plus `"new_user"`) | `error`.
Completed results are one-time reads — persist immediately.

### `POST /api/v1/auth/oauth/exchange` (rate-limited 10/min/IP)

`{"provider","token"}` where token is a native-SDK Google/Apple ID token →
Cognito tokens synchronously (`expires_in` string) plus `"new_user"`.

## Identity / federation

### `GET /api/v1/identity/me`

```json
{
  "user": {"subject","username","email","issuer","token_use",
           "groups": ["product:polymorph:viewer"],
           "custom_claims": {"custom:org_ids": "…"}},
  "federation": {"suite_roles": [], "products": {"polymorph": {"roles": ["viewer"]}},
                 "organizations": {"<orgId>": {"roles": ["member"]}}}
}
```

Role maps tolerate both `{"roles": […]}` and bare `[…]` values.

### `GET /api/v1/identity/federation`

The `federation` object alone.

### `GET /api/v1/identity/access/check?product=&org=&role=&suite_role=`

At least one criterion required → `{"allowed": bool, "checks": {…}, "requested": {…}}`.
This is the authoritative gate; local `FederationProfile` checks are hints.

## Agent introspection

### `POST /api/v1/auth/agent/introspect` (rate-limited 60/min/IP)

Self-authenticating: the token being introspected **is** the bearer; no body,
no shared secret. RFC 7662-shaped:

```json
{"active": true, "sub": "agent:<agentId>", "agent_id": "…",
 "organisation_id": "…", "organisation_slug": "…",
 "scopes": ["…"], "scope": "space delimited",
 "exp": 1780000000, "expires_at": "RFC3339", "token_source": "agent_api_tokens"}
```

Invalid / expired / revoked / non-agent tokens → 200 `{"active": false}`, not
an error. Scopes live on the agent identity, not the token: rotation never
changes permissions.

## Scope grammar

Coarse (same grammar as user groups): `suite:<role>`, `product:<name>:<role>`,
`org:<id>:<role>`. Fine-grained agent families with family-presence semantics
(no scopes of a family = unrestricted, ≥1 = strict allowlist):
`mcp:tools/call:<tool>`, `api:process:run:<workflowRef>`, `db:<name>`, and
`<family>:*` wildcards.
