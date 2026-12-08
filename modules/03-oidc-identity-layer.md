# Module 03: OIDC — The Identity Layer

**Prerequisites:** [Module 02](02-oauth2-and-pkce.md).
**Goal:** Understand how OpenID Connect builds login on top of OAuth 2.0, distinguish ID Tokens from Access Tokens, read discovery metadata, and avoid the email-linking trap.

---

## Core Idea in 3 Sentences

1. **OIDC (OpenID Connect)** adds one standard scope (`openid`), one signed identity JWT (**ID Token**), and one standard discovery document on top of OAuth 2.0.
2. An **ID Token** proves who signed in to a client (`aud == client_id`), while an **Access Token** grants permission to call a protected API (`aud == api_resource`).
3. Always identify a user by the immutable pair **`(iss, sub)`**, never by mutable email alone.

---

## 1. What OIDC Adds to OAuth 2.0

When a client adds `openid` to the OAuth 2.0 `scope` (for example, `scope=openid email profile offline_access`):

1. The Authorization Server (now called an **OIDC Provider** or **IdP**) returns an **`id_token`** alongside `access_token` at the `/token` endpoint.
2. The IdP publishes a **`/userinfo`** endpoint that accepts the `access_token` and returns profile claims (`sub`, `email`, `email_verified`, `name`, `picture`).
3. The IdP publishes a standard discovery JSON document at:
   `https://<issuer>/.well-known/openid-configuration`

### Example Discovery Document

```json
{
  "issuer": "https://idp.example.com/realms/corp",
  "authorization_endpoint": "https://idp.example.com/realms/corp/protocol/openid-connect/auth",
  "token_endpoint": "https://idp.example.com/realms/corp/protocol/openid-connect/token",
  "userinfo_endpoint": "https://idp.example.com/realms/corp/protocol/openid-connect/userinfo",
  "jwks_uri": "https://idp.example.com/realms/corp/protocol/openid-connect/certs",
  "code_challenge_methods_supported": ["S256"]
}
```

> **Security check:** After fetching discovery JSON, verify that `body.issuer === configuredIssuer` and that every returned endpoint uses `https:` (unless loopback in local dev).

---

## 2. ID Token vs Access Token (Do Not Confuse Them!)

This is one of the most common mistakes in engineering:

| Property | ID Token | Access Token |
| --- | --- | --- |
| **Purpose** | Proves **who** the human is and **how/when** they logged in | Grants **permission** to call an API |
| **Format** | Always a signed JWT | Often a JWT (in Keycloak), or opaque (in Google) |
| **Audience (`aud`)** | The **Client** (`client_id`) that requested login | The **Resource Server** (API / Gateway) |
| **Typical claims** | `iss`, `sub`, `aud`, `exp`, `iat`, `azp`, `email`, `email_verified`, `nonce` | `iss`, `sub`, `aud`, `scope`, `roles`, `exp` |
| **Sent to random APIs?** | **No** (except when a specific admission gateway explicitly demands a signed ID Token, as in kagent admission) | **Yes**, in `Authorization: Bearer` |

---

## 3. Essential OIDC Claims

```json
{
  "iss": "https://idp.example.com/realms/corp",
  "sub": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "aud": "guild-web",
  "azp": "guild-web",
  "typ": "ID",
  "exp": 1796754000,
  "iat": 1796753400,
  "email": "alice@example.com",
  "email_verified": true,
  "name": "Alice"
}
```

- **`iss` (Issuer):** Exact URL of the IdP.
- **`sub` (Subject):** Permanent unique ID for Alice inside `iss`.
  - **Public subject:** Same `sub` across all clients in the realm (standard in Keycloak corporate realms so Guild, Claude, and Codex all resolve the same `human|<iss>|<sub>`).
  - **Pairwise subject:** Different `sub` per client (used for privacy in some external IdPs). Always verify whether your IdP uses public or pairwise subjects before sharing principals across clients!
- **`aud` (Audience):** Must contain your `client_id`.
- **`azp` (Authorized Party):** If present, must equal your `client_id`.
- **`email_verified`:** Boolean proving the IdP actually confirmed Alice controls that email address.

---

## 4. The Email Account-Takeover Trap

Imagine Bob knows that `alice@example.com` has a local password admin account in Guild.
Suppose a careless app linked OIDC logins to existing password accounts by matching `email`:

1. If an IdP allows unverified email edits (or an attacker compromises another linked IdP), the attacker asserts `email: "alice@example.com"`.
2. The app sees `alice@example.com` matches Alice's password admin account and logs the attacker in as admin!

**The safe rule (implemented in Guild):**

1. Reject any OIDC login where `email_verified !== true`.
2. Check that `id_token.sub === userinfo.sub`.
3. Look up the user by **`(org_id, oidc_issuer, oidc_subject)`** first.
4. On first login only, match an unbound OIDC record or provision a new `oidc` user with role `member`.
5. **Never auto-link an OIDC login to a `managed` (password) account by email.**

---

## 5. Complete Walkthrough: How Guild Implements OIDC Login

Trace `apps/server/src/platform/http/oidc.ts` from start to finish:

```mermaid
sequenceDiagram
    participant B as Browser (Work/Control SPA)
    participant G as Guild Server
    participant K as Keycloak (IdP)

    B->>G: 1. GET /api/v1/auth/oidc/login?org_id=...&nonce=<64-hex>
    Note over G: 2. Sign HS256 state JWT (org, app, returnTo, exp, nonce)<br/>Derive server-only PKCE verifier = HMAC(jwtSecret, state)<br/>Compute S256 code_challenge
    G-->>B: 3. 302 Location: Keycloak /auth<br/>Set-Cookie: guild_oidc_nonce=<nonce>; HttpOnly; SameSite=Lax; Secure
    B->>K: 4. User signs in at Keycloak
    K-->>B: 5. 302 Location: /api/v1/auth/oidc/callback?code=...&state=...
    B->>G: 6. GET /api/v1/auth/oidc/callback (includes guild_oidc_nonce cookie)
    Note over G: 7. Verify state JWT signature + exp<br/>Constant-time check: exactly one nonce cookie == state.nonce
    G->>K: 8. POST /token (code, code_verifier, client_id, client_secret)
    K-->>G: 9. access_token, refresh_token, id_token
    G->>K: 10. GET /userinfo (Bearer access_token)
    K-->>G: 11. sub, email, email_verified, name
    Note over G: 12. Verify id_token iss, aud, azp, exp, sub == userinfo.sub<br/>Verify email_verified === true<br/>Bind (issuer, sub) -> UserRow<br/>Encrypt & store refresh_token + id_token<br/>Mint Guild opaque session token
    G-->>B: 13. 302 Location: /#oidc_token=<session>&email=...&nonce=...<br/>Clear guild_oidc_nonce cookie (Max-Age=0)
```

Look at **three clever security details** in that real code:

1. **Stateless PKCE + State:** Guild derives `code_verifier = HMAC(jwtSecret, state)`. Because `jwtSecret` never leaves the server, Guild needs no database table for in-flight logins, yet an attacker cannot guess `code_verifier`.
2. **Browser-bound nonce cookie:** Even if an attacker steals a valid `code` + `state` URL and sends it to Alice, Alice's browser does not hold the matching `HttpOnly` `guild_oidc_nonce` cookie, so Guild refuses the callback (`401 login did not originate in this browser`).
3. **Activity-driven IdP recheck (`idp-recheck.ts`):** After login, Guild runs a background refresh-token check on activity intervals.
   - If Keycloak answers `invalid_grant` (Alice was disabled), Guild bumps `auth_generation` and revokes every session and API key.
   - If Keycloak is temporarily down (503/timeout), Guild **does nothing** so a brief IdP outage does not kick active users out.

---

## Check Yourself

1. Why does Guild verify `id_token.sub === userinfo.sub`?
2. Why must Guild reject `email_verified: false` and refuse to auto-link OIDC logins to password accounts?
3. What happens in Guild when the IdP has a 2-minute network outage while Alice is working? What happens when an admin disables Alice in Keycloak?
4. Why does Guild return the session token in `#oidc_token=...` (URL fragment) instead of `?oidc_token=...` (query string)?

---

## Hands-On Now!

Run Lab 01 before moving to Module 04:

```bash
node labs/lab01-jwt-and-pkce.mjs
```

It lets you see HS256/RS256 signatures, JWKS verification, broken-audience attacks, and S256 PKCE math in real output.
