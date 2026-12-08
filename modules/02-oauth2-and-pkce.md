# Module 02: OAuth 2.0 and PKCE

**Prerequisites:** [Module 01](01-authn-authz-sessions-tokens.md).
**Goal:** Understand what OAuth 2.0 solves, how Authorization Code + S256 PKCE works step by step, why public and confidential clients differ, and how native CLI tools log in.

---

## Core Idea in 3 Sentences

1. **OAuth 2.0** lets a client get a scoped **Access Token** for a resource without ever seeing the user's password.
2. The modern standard flow is **Authorization Code + S256 PKCE**, where the browser receives only a short-lived one-time code, never the final token.
3. **PKCE** binds that one-time code to the exact client that started login so a stolen code is useless to an attacker.

---

## 1. The Four OAuth 2.0 Roles

Learn these exact four names. Every OAuth diagram uses them:

| Role | What It Is | Real Example |
| --- | --- | --- |
| **Resource Owner** | The human user who owns the data | Alice |
| **Client** | The app requesting access on Alice's behalf | Guild server, Claude Code CLI, Codex CLI |
| **Authorization Server (AS)** | The server that authenticates Alice and issues tokens | Keycloak, Google OAuth, Okta |
| **Resource Server (RS)** | The protected API that accepts Access Tokens | Agent Gateway MCP endpoint, Grafana API |

---

## 2. Public Clients vs Confidential Clients

Not all clients can keep a secret:

- **Confidential Client:** Runs on your backend server (example: Guild server).
  It holds a `client_secret` in a Kubernetes Secret. Only the server sends `client_secret` to the token endpoint.
- **Public Client:** Runs on the user's device (example: browser SPA, Tauri desktop app, Claude Code CLI, Codex CLI).
  Anyone can inspect a binary or browser bundle, so a public client **cannot** keep a secret.

Because public clients have no `client_secret`, **PKCE is mandatory** for them — and recommended for confidential clients too.

---

## 3. Authorization Code Flow + S256 PKCE (Step by Step)

Why not send the Access Token straight back in the browser URL?
Because browser URLs leak into history, extensions, proxies, and logs.
Instead, OAuth splits the flow into two channels:

- **Front-channel (through the browser):** carries only a temporary, single-use `code`.
- **Back-channel (direct HTTPS POST from Client to AS):** swaps `code` + proof for real tokens.

```mermaid
sequenceDiagram
    participant U as User + Browser
    participant C as Client (App / CLI)
    participant AS as Authorization Server (Keycloak)

    Note over C: 1. Generate random code_verifier<br/>code_challenge = base64url(SHA256(code_verifier))<br/>Generate unguessable state
    C->>U: 2. Redirect to AS /authorize<br/>(client_id, redirect_uri, scope, state, code_challenge, S256)
    U->>AS: 3. User signs in and approves consent
    AS->>U: 4. 302 Redirect to redirect_uri?code=ABC&state=XYZ
    U->>C: 5. Browser delivers code=ABC and state=XYZ
    Note over C: 6. Verify state matches this browser session
    C->>AS: 7. Back-channel POST /token<br/>(grant_type=authorization_code, code=ABC,<br/>code_verifier, redirect_uri, client_id [+ client_secret])
    Note over AS: 8. Compute SHA256(code_verifier)<br/>Check it equals saved code_challenge
    AS-->>C: 9. JSON: access_token, refresh_token, expires_in
```

### Why Each Parameter Exists

| Parameter | Attack It Stops |
| --- | --- |
| **`state`** | **Login CSRF.** Stops an attacker from forcing Alice's browser to finish login into the attacker's own account. |
| **`redirect_uri`** | **Token theft via open redirect.** The AS must match `redirect_uri` **exactly** against a pre-registered allowlist. |
| **`code_challenge` + `code_verifier` (PKCE S256)** | **Authorization code interception.** Even if malware or another app steals `code=ABC`, it cannot compute `code_verifier` from its SHA-256 hash. |
| **`scope`** | **Over-privileged access.** Limits what the Access Token is allowed to request (for example, `mcp:read` or `offline_access`). |

---

## 4. Refresh Tokens and `offline_access`

Access Tokens expire quickly (for example, 5 minutes).
Asking Alice to sign in every 5 minutes would be unusable.

So when the client requests the **`offline_access`** scope (or `access_type=offline` on Google), the Authorization Server also returns a **Refresh Token**:

1. The client stores the Refresh Token **encrypted at rest** (never in plain text, never in logs).
2. When the Access Token expires, the client sends `POST /token` with `grant_type=refresh_token`.
3. The Authorization Server checks if Alice's account and session are still active.
4. If active, it returns a fresh Access Token (and often rotates the Refresh Token).
5. If Alice was disabled or revoked, the Authorization Server answers `400 {"error": "invalid_grant"}`.

> **Refresh token rotation trap:** If two requests try to refresh the same single-use Refresh Token at the exact same millisecond, the second one can fail with `invalid_grant` and accidentally log the user out!
> That is why Guild uses a **per-user refresh lock** (`withRefreshLock` in `apps/server/src/platform/idp-recheck.ts`) so only one refresh runs at a time across all server processes.

---

## 5. How Native CLIs Sign In (Loopback Callback)

How does a terminal tool like **Claude Code** or **Codex** complete a browser OAuth flow?

1. The CLI opens a temporary local HTTP server on `127.0.0.1:<port>` (or `localhost:<port>`).
2. The CLI generates a `code_verifier` and `code_challenge` (S256 PKCE).
3. The CLI opens the system browser to Keycloak's `/authorize` URL with `redirect_uri=http://127.0.0.1:<port>/callback`.
4. Alice signs in inside her normal browser (using her corporate SSO / MFA).
5. Keycloak redirects the browser to `http://127.0.0.1:<port>/callback?code=...&state=...`.
6. The local CLI receives `code`, verifies `state`, and sends `POST /token` with `code_verifier`.
7. The CLI closes its local listener and saves the token securely.

Notice what **ADR 0006** notes about native desktop/CLI clients in Guild's deployment:
They use an **exact registered loopback callback** (`localhost` / `127.0.0.1` on a fixed enrollment port) and S256 PKCE as a registered public client.

---

## 6. What OAuth 2.0 Does NOT Do

OAuth 2.0 was designed for **delegated authorization** ("let this calendar app read my events"), **not** for user authentication ("tell my app who Alice is").

In pure OAuth 2.0:

- The Access Token format is opaque to the Client (the Client should not parse it to identify the user).
- There is no standard endpoint or claim format to learn Alice's name, email, or immutable ID.

To solve authentication on top of OAuth 2.0, the industry created **OpenID Connect (OIDC)** — our next module.

---

## Check Yourself

1. What is the difference between a public client and a confidential client?
2. An attacker intercepts `code=12345` from the browser redirect URL. Why does S256 PKCE stop the attacker from redeeming it?
3. What happens if two server replicas refresh the same rotating refresh token at the same time without a lock?
4. Why is pure OAuth 2.0 alone not a complete user login protocol?

*(Check your answers in [labs/quizzes.md](../labs/quizzes.md).)*
