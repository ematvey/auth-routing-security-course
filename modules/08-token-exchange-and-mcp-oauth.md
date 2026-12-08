# Module 08: Token Exchange (RFC 8693) and MCP OAuth

**Prerequisites:** [Module 06](06-keycloak-deep-dive.md), [Module 07](07-passing-auth-and-routing.md).
**Goal:** Understand why passing one broad token everywhere is dangerous (confused deputy), how RFC 8693 Token Exchange narrows scope and audience, how MCP OAuth discovery (RFC 9728) works, and how personal OAuth brokers isolate upstream tokens.

---

## Core Idea in 3 Sentences

1. **OAuth 2.0 Token Exchange (RFC 8693)** lets a trusted service swap one token for a short-lived, single-audience token bound to one exact downstream target.
2. **MCP OAuth (RFC 9728)** lets any MCP client (like Claude Code or Codex) discover an MCP server's Authorization Server automatically from a `401 WWW-Authenticate` response and sign in with S256 PKCE.
3. Separating **organization MCP audiences** from **personal MCP audiences** ensures that an org token can never call a user's personal integrations (and vice versa).

---

## 1. The Confused-Deputy Problem (Why Audience Isolation Matters)

Suppose Alice has two sets of tools behind Agent Gateway:

- **Organization tools** (`aud = "mcp-org"`): Grafana read, Slack read, Firecrawl read.
- **Personal tools** (`aud = "mcp-personal"`): Alice's private Google Drive or personal Notion account.

What happens if Keycloak issues one single "all-purpose" token with `aud: ["guild", "mcp-org", "mcp-personal"]`?

- Any service or tool that receives that token can replay it against **all three** systems!
- If an organization tool connector logs headers or gets compromised, the attacker immediately gains access to Alice's personal Google Drive.

**The solution:** Mint tokens with **exactly one audience** (`audience.length === 1`), short lifetime (<= 5 minutes), and minimum scope — and enforce `aud` strictly at every gateway route.

---

## 2. How RFC 8693 Token Exchange Works

RFC 8693 adds a standard `grant_type` to Keycloak's `/token` endpoint:

```http
POST /realms/corp/protocol/openid-connect/token HTTP/1.1
Host: idp.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&client_id=guild-server
&client_secret=<secret>
&subject_token=<alice_source_access_token>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&audience=mcp-org-gateway
&scope=mcp:org:read
```

Keycloak checks:

1. Is `client_id` (`guild-server`) authenticated and authorized to perform token exchange?
2. Is `subject_token` valid, unexpired, and signed by this realm?
3. Is `guild-server` permitted to request `audience=mcp-org-gateway` for this user?

If yes, Keycloak returns a new short-lived JWT:

```json
{
  "iss": "https://idp.example.com/realms/corp",
  "sub": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "aud": "mcp-org-gateway",
  "azp": "guild-server",
  "scope": "mcp:org:read",
  "exp": 1796753700
}
```

### Real Verification Checks in Guild (`apps/server/src/platform/idp-recheck.ts`)

Look at the exact defensive checks `exchangeMcpToken()` runs on the exchanged token before using it:

1. `token_type.toLowerCase() === "bearer"` and `token.length <= 8192`.
2. `claims.iss === provider.issuer`.
3. `audience.length === 1 && audience[0] === exchange.audience` (strictly **one** target audience!).
4. `claims.exp > now && claims.exp <= now + 300` (refuses long-lived tokens over 5 minutes!).
5. `(org_id, issuer, claims.sub)` resolves back to the **exact same local user** (`bound.id === user.id`).
6. And downstream, **Agent Gateway independently verifies the RS256 signature** against Keycloak's JWKS before trusting the token!

### Delegation vs Impersonation (`act` Claim)

RFC 8693 also supports an **`act` (Actor)** claim inside delegated tokens:

```json
{
  "sub": "alice-uuid",
  "act": { "sub": "guild-actor-session-42" }
}
```

- **Delegation:** Records **both** the responsible human (`sub`) and the acting workload/client (`act`). Audit logs prove *who asked* and *which tool/agent acted*.
- **Impersonation:** Pretends to be Alice with no record of the acting workload. Avoid impersonation unless a legacy upstream API (like Google Workspace domain-wide delegation) has no delegation concept — and even then, record the Actor separately in your own gateway audit log!

---

## 3. MCP OAuth Discovery (RFC 9728)

How does a brand-new MCP client (like **Claude Code**, **Codex**, or Guild's personal MCP connector in `apps/server/src/integrations/mcp-oauth.ts`) know how to authenticate to an MCP URL like `https://mcp.example.com/org` without hardcoding Keycloak's URL?

It follows the **RFC 9728 Protected Resource Metadata** discovery dance:

```mermaid
sequenceDiagram
    participant C as MCP Client (Claude / Codex / Guild)
    participant RS as MCP Resource Server (Agent Gateway)
    participant AS as Authorization Server (Keycloak)

    C->>RS: 1. POST https://mcp.example.com/org (MCP initialize, no token)
    RS-->>C: 2. 401 Unauthorized<br/>WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/org", scope="mcp:org"
    C->>RS: 3. GET /.well-known/oauth-protected-resource/org
    RS-->>C: 4. {"resource": "https://mcp.example.com/org",<br/>"authorization_servers": ["https://idp.example.com/realms/corp"]}
    C->>AS: 5. GET https://idp.example.com/realms/corp/.well-known/openid-configuration
    AS-->>C: 6. authorization_endpoint, token_endpoint, code_challenge_methods_supported: ["S256"]
    Note over C,AS: 7. Complete Authorization Code + S256 PKCE in browser
    C->>RS: 8. POST https://mcp.example.com/org<br/>Authorization: Bearer <scoped-keycloak-jwt>
    RS-->>C: 9. 200 OK (Filtered tools/list for Alice)
```

Look at the security validations Guild enforces in `apps/server/src/integrations/mcp-oauth.ts`:

1. Every URL must be `https:` with no embedded `user:pass` and no `#fragment`, and must pass the SSRF private-IP guard (`validateUrl`).
2. Every discovery fetch uses `redirect: "error"`.
3. `resourceMetadata.resource` must **exactly match** the MCP endpoint URL the client contacted (stops an attacker from redirecting a client to mint tokens for a different resource!).
4. `authorizationServerMetadata.issuer` must **exactly match** the advertised `authorization_servers[0]`.
5. `code_challenge_methods_supported` must include **`"S256"`** — no downgrade to plain PKCE or no-PKCE.

---

## 4. Personal OAuth Brokers (Keeping Upstream Vendor Tokens Out of Agents)

Suppose Alice connects her **personal** GitHub, Linear, or Google Calendar account to MCP.
Where should Alice's vendor OAuth refresh token live?

**Never inside the LLM sandbox, never inside the model prompt, and never returned to the agent!**

Instead, use a **Personal OAuth Broker** behind Agent Gateway (see ADR 0005 — ContextForge evaluation):

1. Alice completes vendor OAuth consent through the broker's HTTPS callback.
2. The broker binds the encrypted vendor grant to Alice's verified Keycloak `(iss, sub)`.
3. When an agent or CLI invokes Alice's personal tool through Agent Gateway:
   - Agent Gateway verifies Alice's Keycloak token with the dedicated **personal audience** (`aud = "mcp-personal"`).
   - If the caller sends an org-MCP token (`aud = "mcp-org"`), the personal route rejects it!
   - If Bob sends Bob's valid personal token, the broker refuses access to Alice's connection!
   - The broker attaches Alice's vendor token **only on the outbound hop to the vendor API** and keeps raw token retrieval disabled.

---

## 5. Multi-Audience Limitation With Passthrough

Read this subtle real-world architectural constraint from **ADR 0006**:

- In kagent, when an A2A Turn forwards a single incoming caller bearer token via passthrough to multiple `RemoteMCPServer` backends, one passthrough token cannot simultaneously carry two incompatible single-audience restrictions.
- **How the architecture solves it:**
  1. Keep **organization** and **personal** route policies strictly separate at Agent Gateway.
  2. When a downstream broker requires its own audience, **Agent Gateway performs backend token exchange** so only the exchanged downstream token reaches that broker.
  3. On the Actor path (covered next in Module 09), kagent gives the organization `RemoteMCPServer` and the personal `RemoteMCPServer` **distinct origins** so kagent's egress injects **separate Actor JWTs** with distinct audiences (`guild-org-mcp` vs `guild-personal-mcp`)!

---

## Check Yourself

1. Why does Guild reject an exchanged MCP token whose `aud` array has two values or whose `exp` is 1 hour in the future?
2. Walk through the three HTTP requests an MCP client makes during RFC 9728 discovery before opening the browser.
3. Why must `resourceMetadata.resource` match the exact MCP server URL that returned `401`?
4. Why does a personal OAuth broker disable raw token retrieval for calling agents?

*(Check your answers in [labs/quizzes.md](../labs/quizzes.md).)*
