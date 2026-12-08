# Module 00: Foundations — HTTP, TLS, and Trust Boundaries

**Prerequisites:** None.
**Goal:** Understand what travels inside an HTTP request, what TLS protects, why browsers behave differently from CLIs, and what a trust boundary is.

---

## Core Idea in 3 Sentences

1. HTTP is stateless text: every request must carry its own proof of identity.
2. TLS encrypts the wire and verifies the server, but it does not prove which human sent the request.
3. A **trust boundary** is the exact line where a system stops trusting incoming bytes and verifies them itself.

---

## 1. Anatomy of an HTTP Request

An HTTP request has four parts:

```http
POST /api/v1/threads HTTP/1.1
Host: guild.example.com
Authorization: Bearer tok_9f8a7b6c...
Cookie: guild_oidc_nonce=a3f0...
Origin: https://guild.example.com
X-User-Id: human|https://idp.example.com|fake-admin
Content-Type: application/json

{"title": "Q3 analysis"}
```

Look closely at the headers:

- **`Host`**: names the target domain.
- **`Authorization`**: carries a token or credential sent explicitly by client code.
- **`Cookie`**: carries values that the **browser attaches automatically** on matching requests.
- **`Origin`**: tells the server which web app sent the request (`scheme + host + port`).
- **`X-User-Id`**: a custom header. **Any attacker can type any value into it.**

> **Rule 1:** Never trust a request header unless you control every hop between the header's creator and your code.

---

## 2. What TLS Does (and Does Not Do)

**TLS (Transport Layer Security)** wraps a TCP connection (making HTTP into HTTPS).

TLS gives you three guarantees:

1. **Confidentiality:** Network observers cannot read tokens or bodies in transit.
2. **Integrity:** Network attackers cannot alter bytes in transit without breaking the connection.
3. **Server authentication:** The client checks the server's X.509 certificate against a trusted Certificate Authority (CA).

TLS does **not** prove who the client is (unless you enable **mTLS**, covered in Module 09).
Anyone on the internet can open a valid HTTPS connection to `https://guild.example.com`.

---

## 3. Browser Security Model: Origins, Cookies, CORS, and CSRF

Browsers run untrusted JavaScript from thousands of websites at the same time.
To stop `evil.example.org` from stealing your data on `guild.example.com`, browsers enforce strict rules.

### 3.1 What Is an Origin?

An **Origin** is `(scheme, host, port)`:

- `https://guild.example.com` and `https://guild.example.com/control` -> **same origin**.
- `http://guild.example.com` and `https://guild.example.com` -> **different origin** (scheme differs).
- `https://api.guild.example.com` and `https://guild.example.com` -> **different origin** (host differs).
- `https://localhost:1420` and `https://localhost:3000` -> **different origin** (port differs).

### 3.2 Cookies vs `Authorization` Headers

| Property | Cookie | `Authorization: Bearer ...` |
| --- | --- | --- |
| Sent automatically by browser? | **Yes**, on every matching request | **No**, JavaScript must attach it |
| Vulnerable to CSRF? | **Yes**, unless protected | **No**, another site cannot read your JS token |
| Readable by JavaScript? | **No**, if `HttpOnly` flag is set | **Yes**, if stored in JS memory or storage |
| Sent on WebSocket upgrade? | Yes | **No** (browser WebSocket API cannot set custom headers) |

Important cookie flags:

- **`HttpOnly`**: JavaScript (`document.cookie`) cannot read the cookie. Stops XSS scripts from stealing it.
- **`Secure`**: Browser sends the cookie only over HTTPS.
- **`SameSite=Lax`**: Browser sends the cookie on top-level navigation (like an OIDC redirect back to your site), but blocks it on cross-site `POST` forms.
- **`Path=/api/v1/auth/oidc`**: Browser sends the cookie only to that URL prefix.

### 3.3 CORS (Cross-Origin Resource Sharing)

By default, the browser's **Same-Origin Policy** stops JavaScript on `https://evil.example.org` from reading responses from `https://guild.example.com`.

A server can open access to specific other origins by returning:

```http
Access-Control-Allow-Origin: tauri://localhost
Vary: Origin
```

Before sending certain cross-origin requests (like `POST` with `Authorization`), the browser sends an **`OPTIONS` preflight** request first.
If the server does not return the caller's exact origin in `Access-Control-Allow-Origin`, the browser blocks JavaScript from seeing the response.

> **Important nuance:** CORS is enforced by **browsers**, not by `curl` or servers. CORS is not a replacement for authentication.

### 3.4 CSRF (Cross-Site Request Forgery)

In a **CSRF** attack:

1. Alice is signed in to `https://approvals.example.com` with a session cookie.
2. Alice visits `https://evil.example.org`.
3. `evil.example.org` submits a hidden HTML form `POST https://approvals.example.com/approve`.
4. Alice's browser attaches Alice's session cookie automatically.

To stop CSRF on cookie-authenticated endpoints, the server must check:

1. `SameSite=Lax` (or `Strict`) on session cookies.
2. The `Origin` header matches the server's own origin.
3. A per-session **CSRF token** sent in the form body or custom header matches the server session.

---

## 4. SSRF (Server-Side Request Forgery) and Redirect Traps

In an **SSRF** attack, a user gives your server a URL (for example, an MCP server URL or an OAuth metadata URL).
Instead of a public website, the attacker supplies:

- `http://127.0.0.1:8080/admin` (loopback on the server)
- `http://169.254.169.254/latest/meta-data/` (cloud VM metadata service)
- `http://10.0.0.5/internal` (private cluster IP)

If your server blindly calls `fetch(userUrl)`, your server becomes a proxy into your private network.

Three defenses against SSRF on outbound fetches:

1. **Validate the URL scheme and host:** Require `https:` and reject private, loopback, and link-local IP literals (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fe80::/10`).
2. **Disable HTTP redirects (`redirect: "error"`):** An attacker's public URL could return `302 Location: http://169.254.169.254/...`.
3. **Use an egress gateway or Kubernetes NetworkPolicy:** Enforce network isolation below the application layer.

---

## 5. Trust Boundaries

Draw a box around every component you control. Every arrow crossing into a box is a **trust boundary**.

```mermaid
flowchart LR
    Internet["Untrusted Caller (Browser / CLI)"] -->|"TLS + Bearer Token\n(Trust Boundary 1)"| Proxy["Reverse Proxy / Agent Gateway"]
    Proxy -->|"Strips client headers\nStamps verified identity\n(Trust Boundary 2)"| Backend["Internal Service (Guild / kagent)"]
    Backend -->|"Encrypted Secret / mTLS\n(Trust Boundary 3)"| Upstream["Database / Vendor API"]
```

At every trust boundary, ask three questions:

1. **Who is allowed to reach this port at the network level?**
2. **What cryptographic proof does this hop verify?**
3. **Which caller headers must this hop strip before forwarding?**

---

## 6. Real System Nuances (How Guild Applies This)

In Guild (`ematvey/guild`):

1. **Configured origin, never `Host` or `X-Forwarded-Proto`:**
   In `apps/server/src/platform/http/oidc.ts`, Guild builds OIDC redirect URLs strictly from `config.apiUrl`.
   Raw `Host` or `X-Forwarded-Proto` headers can be spoofed if a proxy is misconfigured.
2. **Exact CORS allowlist:**
   In `apps/server/src/platform/http/cors.ts`, Guild allows only the Tauri desktop webview origins (`tauri://localhost`, `http(s)://tauri.localhost`) and the local Vite dev origin (`http://localhost:1420`). It never sends a wildcard `*` for authenticated APIs.
3. **No redirects on security fetches:**
   All OIDC discovery, token exchange, and MCP OAuth fetches use `redirect: "error"`.
4. **URL fragment handoff:**
   After OIDC login, Guild sends the session token back to the browser in the URL `#fragment` (`#oidc_token=...`).
   Browsers never send URL fragments to servers in HTTP requests or access logs.
5. **Approval page CSRF defense:**
   The HTTPS approval decision page checks browser `Origin`, validates a CSRF token, uses a short-lived HTTP session, and rejects anonymous or repeated submissions.

---

## Check Yourself

1. Why does an `Authorization: Bearer` header resist CSRF, while a cookie does not?
2. Why does Guild set `redirect: "error"` when fetching OIDC discovery documents?
3. An attacker sends `X-Forwarded-Proto: http` and `Host: evil.example.org` to an OIDC login endpoint. What breaks if the server uses those headers to build `redirect_uri`?
4. Does CORS stop a Python script or `curl` from calling your API? Why or why not?

*(Check your answers in [labs/quizzes.md](../labs/quizzes.md).)*
