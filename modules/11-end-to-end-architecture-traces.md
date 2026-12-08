# Module 11: End-to-End Architecture Traces

**Prerequisites:** [Module 00](00-foundations-http-tls-trust.md) through [Module 10](10-authorization-approvals-audit.md).
**Goal:** Put every single concept together by tracing **five complete real-world flows** hop by hop through Guild, Keycloak, Agent Gateway, kagent, MCP connectors, Hindsight, and Paired Machines.

---

## Core Idea in 3 Sentences

1. Every component in the stack plays one clear role: **Keycloak** owns identity, **Agent Gateway** enforces admission and tool boundaries, **kagent/Substrate** owns hosted execution, and **Guild** owns product UX, Threads, and Machines.
2. Notice how the **credential changes shape** at every trust boundary — opaque session -> OIDC ID token -> `X-User-Id` -> Actor JWT -> vendor secret.
3. No single token ever crosses the entire system from browser to vendor API!

---

## Trace 1: Alice Opens Guild, Signs In via Corporate SSO, and Connects Live WebSocket

Watch how credentials change across 4 boundaries:

1. **Browser -> Reverse Proxy -> Guild (`/api/v1/auth/oidc/login`):**
   - Browser sends random 64-hex `nonce` and `org_id`.
   - Guild signs an HS256 `state` JWT, derives server-only `code_verifier = HMAC(jwtSecret, state)`, sets `HttpOnly; SameSite=Lax; Secure` cookie `guild_oidc_nonce`, and returns `302` to Keycloak.
2. **Browser -> Keycloak -> Upstream Corporate IdP (Google OIDC or Okta SAML):**
   - If Keycloak brokers to Okta SAML, Keycloak sends a SAML `AuthnRequest`, receives a signed SAML `Assertion` at its broker ACS URL, links it to Alice's Keycloak user UUID, and redirects Alice back to Guild with an OIDC `code` + `state`.
3. **Browser -> Guild (`/api/v1/auth/oidc/callback`):**
   - Guild verifies `state` JWT and constant-time matches the single `guild_oidc_nonce` cookie.
   - Back-channel `POST /token` to Keycloak with `code`, `code_verifier`, `client_id`, `client_secret`.
   - Guild verifies `id_token` (`iss`, `aud`, `azp`, `exp`, `sub === userinfo.sub`) and `email_verified === true`.
   - Guild binds `(issuer, sub)` -> `UserRow`, stores encrypted `refresh_token` and cached `id_token`, and mints a 30-day opaque Guild session token stamped with `auth_generation`.
   - Guild redirects to `/#oidc_token=<session>&nonce=<nonce>` and clears the nonce cookie.
4. **Browser -> Guild WebSocket (`POST /api/v1/ws/ticket` -> `GET /api/v1/ws?ticket=...`):**
   - Browser sends `Authorization: Bearer <session>` to mint a 30-second single-use ticket in memory.
   - Browser upgrades WebSocket using `?ticket=...`; Guild spends the ticket and binds the live socket to Alice's session and `auth_generation`.

---

## Trace 2: Alice Sends a Message to a Hosted kagent Agent

Now Alice types `"Check Grafana latency for service checkout"` in her Guild Thread:

```mermaid
sequenceDiagram
    participant B as Browser
    participant Guild as Guild Server
    participant KC as Keycloak
    participant GW as Agent Gateway (:4007)
    participant Kagent as kagent Controller

    B->>Guild: 1. POST /api/v1/work/threads/:id/turns<br/>Authorization: Bearer <guild-session>
    Note over Guild: 2. Validate session + auth_generation<br/>Check Thread ownership & Agent "use" access<br/>Schedule background IdP recheck if interval passed
    Guild->>KC: 3. (If cached ID token expired/within 60s skew)<br/>POST /token grant_type=refresh_token (under per-user lock)
    KC-->>Guild: 4. Fresh signed OIDC ID Token (typ: "ID", iss, sub, aud)
    Guild->>GW: 5. A2A SendStreamingMessage<br/>Authorization: Bearer <signed-oidc-id-token>
    Note over GW: 6. Verify RS256 signature via Keycloak JWKS<br/>Verify iss, aud, exp, typ == "ID", exact path<br/>STRIP Authorization header<br/>STAMP X-User-Id: human|<iss>|<sub>
    GW->>Kagent: 7. Forward A2A request (over private cluster network)<br/>X-User-Id: human|<iss>|<sub>
    Note over Kagent: 8. Controller in trusted-proxy mode binds Session<br/>to human|<iss>|<sub> and runs Actor Turn
```

Look closely at Step 6 -> Step 7:

- Guild never invents `X-User-Id`. Guild sends a cryptographically signed OIDC ID token to Agent Gateway.
- Agent Gateway verifies the signature, strips the token, stamps `X-User-Id: human|<iss>|<sub>`, and forwards over a NetworkPolicy-protected cluster path to kagent.

---

## Trace 3: Hosted Actor Calls an Organization MCP Tool (Grafana) and Recalls Hindsight Memory

Inside the running kagent Turn, the sandboxed Actor wants to call Grafana and recall Alice's private Hindsight memory:

1. **Actor Sandbox -> Substrate Egress Gateway:**
   - The sandbox has **zero** Keycloak tokens and **zero** Grafana API keys.
   - Substrate egress injects a short-lived signed **Actor JWT** with the destination's exact audience.
2. **Egress Gateway -> Agent Gateway (Actor MCP Listener):**
   - Agent Gateway forwards the Actor JWT to the standalone **`actor-identity-resolver`**.
3. **`actor-identity-resolver` -> kagent Controller (gRPC):**
   - Calls `ResolveAgentIdentity` to verify the Actor JWT and learn `(agent, sessionId)`.
   - Looks up the Session's committed principal (`human|<iss>|<sub>`).
   - Resolves Alice's organization roles, Workspace account mapping, and Hindsight bank scope `(Org, Agent, Member)` directly from installation policy — **without even calling Guild**!
4. **Agent Gateway -> Upstream Connector (Grafana / Hindsight):**
   - Agent Gateway checks Alice's tool allowlist and grant policy.
   - Agent Gateway **strips** the Actor JWT completely.
   - For Grafana: Agent Gateway injects the Grafana API credential from a Kubernetes Secret.
   - For Hindsight: Agent Gateway scopes the request to Alice's private bank `(Org, Agent, Member)` so Alice never sees Bob's private memory even on a shared Agent!

---

## Trace 4: Alice Connects Claude Code or Codex Directly to Corporate MCP

Even if **Guild is completely stopped**, Alice can use corporate MCP tools from her laptop CLI:

1. **CLI -> Tailnet MCP Endpoint -> Agent Gateway (`POST /org`):**
   - Tailnet ingress exposes only the corporate MCP routes and OAuth metadata (no admin routes, no internal fixtures).
   - Gateway responds `401 WWW-Authenticate: Bearer resource_metadata="..."`.
2. **CLI performs RFC 9728 Discovery -> Keycloak Login:**
   - CLI opens Alice's browser to Keycloak with S256 PKCE and exact loopback callback `http://127.0.0.1:<port>/callback`.
   - Alice logs in and gets a scoped Keycloak Access Token (`aud = org-mcp`, `sub = alice-uuid`).
3. **CLI calls a read tool (e.g., Grafana read):**
   - Agent Gateway verifies Keycloak JWT (`iss`, signature, `aud`, `exp`), resolves `human|<iss>|<sub>`, checks Alice's PostgreSQL/Keycloak grants, strips Alice's JWT, injects Grafana secret, and returns the read result.
4. **CLI calls a write tool requiring approval:**
   - Agent Gateway calls **ExtMCP Approval Processor** over **mTLS** (protected by NetworkPolicy).
   - Processor checks Alice's live grant, creates an exact-call pending approval bound to `(principal, connector revision, tool, canonical args, expiry)`, and returns an approval URL in the MCP error result.
   - Alice opens the approval URL in her browser -> signs in to the **HTTPS Approvals App** via Keycloak OIDC+PKCE -> approves the exact arguments (verified with `Origin` + CSRF token).
   - CLI retries with the approval reference -> Processor atomically claims the single-use receipt in PostgreSQL -> Gateway strips the approval reference and dispatches **once** -> replay is refused and audited!

---

## Trace 5: Hosted Actor Downloads a Thread File Attachment

Alice uploaded `report.pdf` to her Guild Thread and asks her Agent to analyze it:

1. Guild stores `report.pdf` in S3-compatible object storage and gives the Actor a Thread-scoped internal Agent Gateway URL (`/api/v1/internal/hosted-files/...`) plus the non-secret header `Authorization: actor`.
2. Actor runs `curl` against that internal gateway URL with `Authorization: actor`.
3. **Substrate Egress Gateway** intercepts the allowed destination and replaces `Authorization: actor` with a signed **Actor JWT** (`aud: ["guild-hosted-files", "kagent-agent-info"]`).
4. **Agent Gateway** routes `/api/v1/internal/hosted-files` to Guild.
5. **Guild (`apps/server/src/platform/http/attachments.ts`)** pre-checks `aud`, calls kagent gRPC `ResolveAgentIdentity`, checks `activeActorMember` (confirming the Session's Member still has `use` access to the active Agent and owns that exact Thread), and streams `report.pdf`.
6. If someone copies the URL to another Thread or another Machine, it fails with `401` because the URL itself holds **zero authority**.

---

## Final Synthesis: The 7 Rules to Remember Forever

Whenever you design, debug, or audit any auth/routing system, apply these seven rules:

1. **Identity is `(issuer, subject)`, never email.**
2. **Every token must have one narrow audience (`aud`) and a short lifetime (`exp`).**
3. **OIDC/SAML is for login; SCIM (and refresh rechecks) are for lifecycle and offboarding.**
4. **Verify at the gateway, strip caller headers, and lock down backends with NetworkPolicy + mTLS.**
5. **Never put raw user tokens or vendor secrets inside browser URLs, logs, or untrusted AI sandboxes.**
6. **Check live authorization at both discovery time and execution time.**
7. **Bind approvals to exact arguments + connector revision and consume receipts atomically once.**

---

## Next Step

Test your mastery against the full quiz and real-world incident drills in [labs/quizzes.md](../labs/quizzes.md)!
