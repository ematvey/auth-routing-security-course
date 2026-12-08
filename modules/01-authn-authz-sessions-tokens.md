# Module 01: AuthN, AuthZ, Sessions, and Tokens

**Prerequisites:** [Module 00](00-foundations-http-tls-trust.md).
**Goal:** Distinguish authentication from authorization, compare opaque sessions with JWTs, understand asymmetric signing (JWKS), and see how instant revocation works.

---

## Core Idea in 3 Sentences

1. **Authentication (AuthN)** proves who the caller is; **Authorization (AuthZ)** decides what that caller can do.
2. **Opaque tokens** require a database lookup on every request, while **JWTs** carry self-contained signed claims that any service can verify offline.
3. Because JWTs cannot be deleted once issued, real systems combine short JWT lifetimes with server-side sessions or **auth generations** for fast revocation.

---

## 1. AuthN vs AuthZ vs Principal

Keep these three concepts completely separate:

| Concept | Question It Answers | Example Failure HTTP Code |
| --- | --- | --- |
| **Authentication (AuthN)** | "Who are you? Prove it." | `401 Unauthorized` |
| **Principal** | "What is your canonical ID inside this system?" | `human\|https://idp.example.com\|u-123` |
| **Authorization (AuthZ)** | "Are you allowed to perform action X on resource Y?" | `403 Forbidden` (or `404 Not Found` to hide existence) |

> **Security trap:** Never use an email address as a permanent principal key. Emails change when people marry, switch departments, or get recycled after an employee leaves. Always bind to an immutable ID (like `issuer + subject` or a UUID).

---

## 2. Opaque Session Tokens vs JWTs

When a user logs in, the server gives the client a bearer credential. There are two main designs.

### 2.1 Opaque Session Token (Stateful)

The server generates 32 random bytes (for example, `g_s_8f4c...`), stores `SHA-256(token)` in PostgreSQL, and sends the raw token once to the client.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    participant DB as PostgreSQL
    C->>S: GET /api/v1/threads (Authorization: Bearer raw_token)
    S->>DB: SELECT user WHERE token_hash = sha256(raw_token)
    DB-->>S: UserRow (alice, role=member, auth_gen=3)
    S-->>C: 200 OK
```

- **Strength:** Instant revocation. Delete the row (or bump `auth_generation`), and the token fails on the very next request.
- **Strength:** The token reveals zero data if someone glances at it.
- **Weakness:** Every service that verifies the token must talk to the database (or a central session store).

### 2.2 JSON Web Token — JWT (Stateless / Self-Contained)

A JWT is three Base64URL-encoded strings joined by dots:

```text
<header>.<payload>.<signature>
```

1. **Header (JSON):** Names the signing algorithm (`alg`) and key ID (`kid`).
   ```json
   { "alg": "RS256", "typ": "JWT", "kid": "key-2026-01" }
   ```
2. **Payload (JSON):** Contains **claims** about the principal and token limits.
   ```json
   {
     "iss": "https://idp.example.com/realms/corp",
     "sub": "8d4c91f2-11aa-4b9c-9012-1234567890ab",
     "aud": "mcp-org-gateway",
     "exp": 1796753700,
     "iat": 1796753400
   }
   ```
3. **Signature:** Cryptographic proof over `base64url(header) + "." + base64url(payload)`.

> **Critical warning:** Base64URL is **encoding, not encryption**. Anyone holding a JWT can decode the header and payload immediately. Never put passwords or secrets inside a JWT payload.

---

## 3. Symmetric (HS256) vs Asymmetric (RS256 / ES256) Signing

### 3.1 HS256 (HMAC-SHA256 — Symmetric)

- One **shared secret** both signs and verifies the token.
- Good when **the same server** both creates and checks the token (for example, Guild's short-lived OIDC `state` JWT).
- **Bad across multiple services:** If Service B gets the shared secret to verify tokens, Service B can also **forge** tokens for any user.

### 3.2 RS256 / ES256 (RSA / ECDSA — Asymmetric) + JWKS

- The Identity Provider keeps a **private key** strictly inside the IdP to **sign** tokens.
- The IdP publishes its **public keys** at a well-known URL called a **JWKS (JSON Web Key Set)**, such as:
  `https://idp.example.com/realms/corp/protocol/openid-connect/certs`
- Any gateway or microservice downloads the public keys (matching `kid`), caches them, and verifies signatures locally.
- **No microservice can forge a token**, because no microservice has the private key.

---

## 4. Mandatory JWT Verification Checklist

Decoding a JWT without verifying it is a critical vulnerability.
Every verifier must check **all seven rules**:

1. **Algorithm (`alg`):** Allow only the expected algorithm (reject `alg: "none"`, reject HS256 when expecting RS256).
2. **Signature:** Verify the signature with the trusted key (from JWKS for asymmetric, or server secret with constant-time compare for HS256).
3. **Issuer (`iss`):** Must match the exact configured IdP URL.
4. **Audience (`aud`):** Must match **this specific service**. (Prevents taking a token issued for App A and replaying it at App B.)
5. **Expiry (`exp`):** Must be in the future (with at most small clock skew, e.g., 60 seconds).
6. **Subject (`sub`):** Must be non-empty.
7. **Token type (`typ`):** When expecting an OIDC ID Token or Access Token, check `typ` if the issuer sets it (for example, `typ == "ID"`).

---

## 5. The Revocation Problem and `auth_generation`

Suppose Alice's laptop is stolen at 10:00 AM.

- With a **JWT** valid for 60 minutes, the thief can keep using it until 11:00 AM unless every verifier checks a revocation list.
  That is why production access JWTs stay **very short-lived** (1 to 5 minutes).
- With **opaque sessions**, how do you revoke 4 browser sessions, 2 desktop sessions, 3 API keys, and 1 unused pairing token in one atomic operation?

**Pattern: `auth_generation`** (used in Guild):

1. Each user row in PostgreSQL has an integer column: `auth_generation = 4`.
2. Every session, API key, and pairing token created for that user copies `auth_generation = 4` onto its credential row.
3. Every request checks: `credential.auth_generation == user.auth_generation`.
4. To revoke **everything** for Alice (password reset, compromised account, or IdP refusal), the server runs one atomic update: `UPDATE users SET auth_generation = auth_generation + 1`.
5. Every older session, API key, and pairing token stops working immediately.

---

## 6. Real System Nuances (How Guild Uses Credentials)

Guild uses four distinct server-managed credentials (see `docs/domain/002-access.md`):

| Credential | Format | Stored As | Lifetime | Purpose |
| --- | --- | --- | --- | --- |
| **Login session** | Opaque random bearer | SHA-256 hash in PostgreSQL | 30 days, sliding | Browser and desktop HTTP API calls |
| **API key** | Opaque bearer | SHA-256 hash in PostgreSQL | Until revoked | Org or Member scripts calling gateway/tools |
| **Pairing token** | One-time code (`g1.<url>.<secret>`) | Hashed in PostgreSQL | 30 min default | Enrolls a desktop client into a session |
| **Connect ticket** | Single-use random string | In memory only | 30 seconds | Authenticates one WebSocket upgrade |

Notice also how Guild prevents a subtle race condition (`apps/server/src/platform/http/auth.ts`):
When Alice logs in with a password, Guild reads `auth_generation` during credential verification and stamps **that** generation onto the new session.
If an admin resets Alice's password between verification and session insert, the newly minted session carries the stale generation and is already dead.

---

## Check Yourself

1. Can anyone read the JSON payload of a signed RS256 JWT without the secret key?
2. Why should you never use HS256 to sign tokens issued by Keycloak and verified by 10 separate microservices?
3. What attack becomes possible if Service B forgets to check the `aud` claim on a valid JWT from the right `iss`?
4. How does `auth_generation` revoke sessions, API keys, and pairing tokens in one step?

*(Run `node labs/lab01-jwt-and-pkce.mjs` after Module 03 to practice JWT signing and verification live.)*
