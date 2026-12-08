# Module 06: Keycloak Deep Dive

**Prerequisites:** [Module 02](02-oauth2-and-pkce.md) through [Module 05](05-scim-2-0-lifecycle.md).
**Goal:** Understand every moving part inside Keycloak — Realms, Clients, Identity Brokering, User Federation, Scopes, Audience Mappers, Roles, and Token Exchange — and why Guild's stack puts Keycloak in the middle.

---

## Core Idea in 3 Sentences

1. **Keycloak** is a self-hosted Identity Provider **and** Identity Broker that speaks OIDC, OAuth 2.0, SAML 2.0, and LDAP/AD.
2. Instead of forcing every app, CLI, and gateway to integrate separately with Google, Okta, or Entra ID, every internal component trusts **one Keycloak Realm** and one canonical principal format (`human|<issuer>|<sub>`).
3. Inside Keycloak, **Clients**, **Client Scopes**, and **Protocol Mappers** control the exact `aud`, `scope`, `roles`, and `exp` claims written into every token.

---

## 1. Why Put Keycloak in the Middle? (The Broker Pattern)

Suppose your company uses Google Workspace or Okta/Entra SAML today, and you run:

- **Guild** (web & desktop app)
- **Agent Gateway** (kagent admission + MCP routes)
- **Claude Code & Codex** (native CLI clients using PKCE + MCP OAuth)
- **Approvals App** (HTTPS decision page)
- **Hindsight** (scoped memory service)

If every component talked directly to Google or Okta:

- Google does not easily let you mint custom single-audience MCP tokens (`aud: "mcp-org"`, `aud: "mcp-personal"`) or run RFC 8693 Token Exchange for internal gateways.
- Switching corporate IdPs later (for example, Google -> Okta SAML) would break every app and change every user's `(iss, sub)`!

With **Keycloak as an Identity Broker**:

```mermaid
flowchart LR
    Upstream["Upstream Corporate IdP<br/>(Google OIDC / Okta SAML / Entra SAML)"]
    KC["Keycloak Realm<br/>https://idp.example.com/realms/corp"]
    Guild["Guild Server<br/>(Confidential Client)"]
    CLI["Claude Code / Codex<br/>(Public PKCE Clients)"]
    GW["Agent Gateway<br/>(Verifies Realm JWKS)"]
    Approvals["Approvals Web App<br/>(Confidential Client)"]

    Upstream <-->|"Identity Brokering<br/>(SAML or OIDC)"| KC
    Guild <-->|"OIDC + Refresh +<br/>Token Exchange"| KC
    CLI <-->|"OIDC + S256 PKCE +<br/>Loopback Callback"| KC
    Approvals <-->|"OIDC + S256 PKCE"| KC
    KC -.->|"Public JWKS keys"| GW
```

Every internal client gets:

1. The **exact same Issuer** (`https://idp.example.com/realms/corp`).
2. The **exact same Subject** (`sub` = Alice's Keycloak user UUID).
3. Therefore the **exact same Canonical Principal** (`human|https://idp.example.com/realms/corp|<uuid>`) across Guild, Claude, Codex, kagent, and Hindsight!

---

## 2. Core Keycloak Building Blocks

Learn these eight objects — they make up 95% of Keycloak administration:

### 2.1 Realm

A **Realm** is a completely isolated tenant inside Keycloak.

- Has its own users, groups, roles, clients, signing keys (JWKS), and issuer URL (`https://idp.example.com/realms/<realm-name>`).
- Never use the built-in `master` realm for applications; `master` is strictly for Keycloak super-admins.
- Each deployment environment (dev, staging, prod) gets its own realm or Keycloak instance.

### 2.2 Identity Providers (Brokering) vs User Federation

Do not mix these two up:

| Feature | What It Connects To | How Login Works |
| --- | --- | --- |
| **Identity Provider (Brokering)** | External **OIDC** or **SAML 2.0** IdP (Google, Okta, Entra ID) | Keycloak redirects the user's browser to Google/Okta, receives the assertion/token at Keycloak's broker callback, links it to a Keycloak user, and issues Keycloak's own tokens. |
| **User Federation** | Directory server (**LDAP** or **Active Directory**) | User types password directly into Keycloak's login page; Keycloak binds to LDAP on the back-channel to verify the password and pull groups. |

> **Bootstrap nuance from ADR 0011:** When setting up federated login (Keycloak brokering to Google/Okta), the upstream IdP must accept Keycloak's exact broker callback URL. Always verify that the broker links the upstream identity to the existing Keycloak user before cutting over apps to the new issuer.

### 2.3 Clients

A **Client** is any application or CLI that asks Keycloak to authenticate users or issue tokens.

Two main types in Keycloak:

1. **Confidential Client** (`Client authentication = ON`):
   - Examples: `guild-server`, `approvals-web`.
   - Has a `client_secret` (stored in a Kubernetes Secret).
   - Can perform server-side `/token` calls, refresh tokens, and **Token Exchange (RFC 8693)**.
2. **Public Client** (`Client authentication = OFF`):
   - Examples: `claude-code-mcp`, `codex-mcp`, browser SPAs.
   - Has **no** `client_secret`.
   - Must enforce **PKCE Code Challenge Method = S256** and exact **Valid Redirect URIs** (such as `http://127.0.0.1:43123/callback`).

### 2.4 Roles and Groups

- **Realm Roles:** Global roles across the whole realm (e.g. `org-admin`, `mcp-org-reader`).
- **Client Roles:** Roles scoped to one specific client/resource (e.g. `grafana:read`, `slack:read`).
- **Groups:** Collections of users (e.g. `team-platform`, `team-finance`). You can attach roles to a group so every member inherits them automatically.

### 2.5 Client Scopes and Protocol Mappers (Crucial!)

By default, Keycloak does **not** put every audience or group into every token.
**Client Scopes** and **Protocol Mappers** are the rules that shape the JWT payload!

- **Default Client Scopes:** Always included when a client requests a token (e.g., `openid`, `email`, `profile`, `roles`).
- **Optional Client Scopes:** Included **only** when the client explicitly asks for them in `scope=...` (e.g., `offline_access`, `mcp:org`, `mcp:personal`).
- **Protocol Mappers:** Small transforms inside a Client Scope that write specific JWT claims:
  - **Audience Mapper:** Adds a target value (like `mcp-org-gateway`) to the token's `aud` claim!
  - **Group Membership Mapper:** Writes the user's groups into a `groups` claim.
  - **User Attribute Mapper:** Copies a custom attribute into a claim.

> **Why Audience Mappers matter so much:**
> If you forget to add an Audience Mapper for `mcp-org-gateway` to the `mcp:org` scope, Keycloak issues a valid JWT with `aud: "account"` (Keycloak's default) — and **Agent Gateway will reject it with 401/403** because the audience does not match!

### 2.6 `offline_access` Scope and Offline Sessions

- Normal Keycloak sessions expire when the user goes idle or logs out.
- Requesting `scope=... offline_access` mints an **Offline Refresh Token** that stays valid across restarts until explicitly revoked or expired.
- **Gotcha from ADR 0011:** In Keycloak, a user must have the `offline_access` role (or the client scope must be allowed for that user/client). If a user's roster entry does not allow `offline_access`, Guild's sign-in request (`scope="openid email profile offline_access"`) will fail!

### 2.7 Token Lifespans and Key Rotation

Typical security-hardened Keycloak realm settings:

- **Access Token Lifespan:** Short — **1 to 5 minutes** (remember: Guild rejects exchanged MCP tokens with more than 300 seconds remaining!).
- **ID Token Lifespan:** Short — matches access token or admission window; Guild caches it encrypted and refreshes it 60 seconds before expiry (`ID_TOKEN_SKEW_MS = 60_000`).
- **Refresh Token / Offline Token:** Longer-lived, rotated on use, revocable instantly in Keycloak Admin Console ("Logout all sessions" / disable user).
- **Realm Keys (JWKS):** Keycloak signs with RS256/ES256 keys exposed at `/realms/<name>/protocol/openid-connect/certs`. Gateways fetch JWKS dynamically so key rotations happen without downtime.

### 2.8 Standard Token Exchange (RFC 8693) in Keycloak

Keycloak supports **OAuth 2.0 Token Exchange**:

1. Client A (`guild-server`) sends Alice's valid Keycloak token to `/protocol/openid-connect/token` with:
   - `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`
   - `subject_token=<alice_access_token>`
   - `audience=mcp-org-gateway`
   - `scope=mcp:org`
2. Keycloak verifies that `guild-server` is allowed to exchange tokens for target audience `mcp-org-gateway`.
3. Keycloak issues a brand-new, short-lived JWT with `sub = Alice`, `aud = "mcp-org-gateway"`, and only the allowed MCP scopes.

*(We cover Token Exchange and why it prevents confused-deputy attacks in detail in Module 08.)*

---

## 3. Common Keycloak Failure Modes (Debugging Checklist)

When Keycloak login or token verification fails, check these five things first:

| Symptom | Most Likely Keycloak Cause |
| --- | --- |
| `invalid_redirect_uri` | Callback URL is not listed verbatim under the Client's **Valid Redirect URIs** (check trailing slash and `http` vs `https`). |
| `invalid_scope` or login fails for one user | Client or user lacks permission for an optional scope like `offline_access` or `mcp:org`. |
| Gateway rejects a valid Keycloak JWT (`401`/`403`) | Missing **Audience Mapper** (`aud` does not match gateway policy) or wrong `typ` (`Bearer` vs `ID`). |
| Refresh fails randomly under load (`invalid_grant`) | Refresh token rotation is on, and two concurrent requests used the same refresh token without a lock. |
| Email is missing or `email_verified` is `false` | Upstream broker mapper did not map email, or Keycloak user's `Email Verified` toggle is OFF. |

---

## Check Yourself

1. What is the difference between **Identity Brokering** and **User Federation** in Keycloak?
2. Why does a stack use Keycloak in front of Google/Okta instead of pointing every service directly at Google/Okta?
3. Alice gets a valid JWT from Keycloak, but Agent Gateway rejects it with `403`. What claim is most likely missing, and which Keycloak feature adds it?
4. Why does Guild's OIDC login fail if the Keycloak client or user cannot request `offline_access`?

*(Check your answers in [labs/quizzes.md](../labs/quizzes.md).)*
