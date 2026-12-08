# Module 07: Passing Auth Across Hops and Routing

**Prerequisites:** [Module 00](00-foundations-http-tls-trust.md) through [Module 06](06-keycloak-deep-dive.md).
**Goal:** Understand how identity moves across reverse proxies, gateways, WebSockets, preview links, and Kubernetes network boundaries — and where spoofing happens if you get one hop wrong.

---

## Core Idea in 3 Sentences

1. In a multi-service system, **the gateway verifies the caller's token once, strips caller credentials, and passes a clean, verified identity to the backend** (or exchanges the token for a narrower downstream token).
2. A backend that trusts a plain header like `X-User-Id` (**trusted-proxy mode**) is safe **only** when network policies guarantee that no client can bypass the gateway.
3. Different surfaces (public users, admin dashboards, WebSockets, browser iframes, internal workloads) need **different routes, listeners, and credential shapes**.

---

## 1. The Four Ways Auth Passes From Hop A to Hop B

When Service A receives an authenticated request and calls Service B, how should Service B know who the user is?

| Pattern | How It Works | When to Use | Danger If Misused |
| --- | --- | --- | --- |
| **1. Gateway Header Stamping (`trusted-proxy`)** | Gateway verifies JWT, **strips** any client-sent `X-User-Id`, and stamps `X-User-Id: human\|<iss>\|<sub>`. | Gateway -> internal backend (like Agent Gateway -> kagent controller). | **Total takeover** if anything can reach the backend directly without passing through the gateway! |
| **2. Token Passthrough** | Service A forwards the caller's exact `Authorization: Bearer <jwt>` to Service B. | Only when Service B is the intended `aud` of that token (or checks its own policy). | **Confused deputy / over-privileged forwarding:** Service B can replay that broad token against Service C! |
| **3. Token Exchange (RFC 8693)** | Service A swaps the incoming token at Keycloak for a short-lived token whose `aud` is strictly Service B. | Delegated calls across distinct trust zones (Guild -> MCP Gateway). | Slightly more latency; requires IdP exchange support. |
| **4. Credential Substitution (Gateway Injection)** | Gateway verifies caller (human or Actor), **strips** the caller token completely, and injects a backend/vendor secret from a K8s Secret or personal OAuth broker. | Calling external vendors (Grafana, Slack, LLM providers, Firecrawl). | Caller-supplied headers must NEVER choose which upstream credential gets injected. |

---

## 2. The #1 Proxy Bug: Header Spoofing (`X-User-Id`)

Look at what happens when a proxy or backend misses **one** rule:

```mermaid
flowchart LR
    Attacker["Attacker sends:<br/>X-User-Id: human|idp|admin"] -->|"Bug A: Proxy appends<br/>instead of overwriting"| BadGW["Misconfigured Proxy"]
    Attacker -->|"Bug B: Direct Pod IP<br/>bypasses proxy"| Backend["kagent Controller<br/>(trusted-proxy mode)"]
    BadGW --> Backend
```

To make **trusted-proxy mode** safe (as documented in **ADR 0006** and **ADR 0011**):

1. **Network isolation:** A Kubernetes `NetworkPolicy` allows TCP connections to the backend controller port **only** from the Agent Gateway Pods (and its authorized dashboard/Actor runtime). No public ingress, no arbitrary Pod can reach it.
2. **Strip before stamp:** The gateway unconditionally deletes incoming `X-User-Id` (and any internal identity headers) before stamping the value derived from the verified JWT.
3. **Exact path matching:** The gateway enforces exact allowed paths so an attacker cannot use path traversal (`/api/../admin`) to reach unintended endpoints.
4. **Never confuse open-mode values with verified identity:** As ADR 0006 warns, in kagent's open mode, a session creator comes from an unverified `X-User-Id`. Production admission must verify the OIDC ID Token (`iss`, signature, `aud`, `typ == "ID"`) at Agent Gateway first.

---

## 3. Listener and Route Separation on One Shared Gateway

In Guild, one shared **Agent Gateway** data plane serves multiple very different traffic classes.
How does it keep them isolated? By using **separate listeners, ports, and routes** with distinct policies:

| Listener / Route | Who Calls It | Auth Verified | Network Exposure |
| --- | --- | --- | --- |
| **Public Guild Origin** | User browsers & Tauri desktop | OIDC login -> Guild opaque session bearer | Public HTTPS reverse proxy |
| **kagent Admission (`:4007`)** | Guild server, authorized kagent submitters | Verified Keycloak OIDC ID Token (`typ == "ID"`) -> stamps `X-User-Id` | Cluster-internal / controlled ingress |
| **Tailnet Corporate MCP** | Native Claude Code & Codex on employee laptops | Keycloak OAuth Access Token (`aud = org-mcp`, PKCE) | Private Tailnet only (excludes admin & personal fixtures) |
| **Actor MCP & Hosted Files** | Sandboxed kagent Actors | Substrate Actor JWT verified via `actor-identity-resolver` / kagent gRPC | Cluster-internal egress gateway only |
| **K8s Workload MCP Listener** | Independent Kubernetes cron/service workloads | Projected K8s ServiceAccount JWT (`sub` + `uid` + dedicated `aud`) | Cluster-internal only |
| **Gateway & kagent Admin** | Platform operators | Private tailnet + NetworkPolicy | Tailnet-only, never public internet |

> **Design rule:** Never put an admin route, a direct human OAuth route, and an internal workload route behind one permissive wildcard listener. Separate listeners = separate trust boundaries.

---

## 4. Routing Surfaces Inside Guild: Work vs Control Center

Even inside the Guild TypeScript server itself, routing enforces surface boundaries (`apps/server/src/platform/http/client-contract.ts`):

- **Work surface** (`/`, API prefix `/api/v1/work/*`): day-to-day chat, threads, projects, machines, personal skills, pairing.
- **Control Center surface** (`/control`, API prefix `/api/v1/control/*`): org administration, user/team management, global activity, usage, shared agent management.

When `registerClientContracts` registers routes:

1. It mirrors allowed endpoints under `/api/v1/work/...` and/or `/api/v1/control/...` according to explicit regex allowlists.
2. If a Work client tries to call an admin-only Control Center route, the `onRequest` hook rejects it with `404 Not Found` before the handler even runs.
3. Even an admin using the Work surface cannot accidentally mutate shared agent access from Work — they must use Control Center (`"manage agent access in the Control Center"`).

---

## 5. Solving Browser Transport Limits: WebSocket Tickets and Preview Links

Normal HTTP `fetch()` calls can set `Authorization: Bearer <token>`.
Two standard browser features **cannot**:

### 5.1 WebSockets (`apps/server/src/platform/http/ws.ts`)

The browser's `new WebSocket(url)` API **cannot send custom `Authorization` headers**.
Putting a 30-day session token into `?token=...` is dangerous because URLs land in proxy logs, browser history, and crash reports.

**The Connect Ticket pattern:**

```mermaid
sequenceDiagram
    participant C as Browser / Desktop
    participant G as Guild Server

    C->>G: 1. POST /api/v1/ws/ticket<br/>Authorization: Bearer <30-day-session-token>
    Note over G: Verify session<br/>Mint random ticket in memory (TTL = 30s, single-use)
    G-->>C: 2. 200 {"ticket": "tkt_a91f..."}
    C->>G: 3. GET /api/v1/ws?ticket=tkt_a91f...<br/>Upgrade: websocket
    Note over G: Consume & delete ticket immediately<br/>Bind socket to User + session_hash + surface
    G-->>C: 4. 101 Switching Protocols
```

- If `tkt_a91f...` appears in an access log, it is **already spent** and useless within milliseconds.
- While the socket stays open, Guild periodically checks that the underlying session and `auth_generation` are still valid (every 5 seconds) and closes the socket if revoked.

### 5.2 Attachment Preview Links (`apps/server/src/platform/http/attachments.ts`)

An `<img src="...">` or sandboxed `<iframe src="...">` also cannot attach `Authorization: Bearer`.
Guild solves this with a short-lived, **HMAC-signed preview link** scoped to one exact `(kind, attachmentId)`:

- The server verifies the HMAC signature and expiry (`verifyPreviewLink`).
- The link authorizes **only** reading that one attachment — never any other API call.
- Responses include `X-Content-Type-Options: nosniff` and safe `Content-Disposition` headers so uploaded HTML/files cannot run scripts on Guild's origin.

---

## 6. Routing External Connectors Without SSRF (`/connectors/<sha256>`)

Look at one more smart routing pattern in `docs/deploy-nuances.md`:
How does Guild route outbound MCP or OAuth token calls through an internal Agent Gateway without letting callers pick arbitrary internal hosts?

- For every approved upstream endpoint URL (for example, `https://mcp.vendor.example.com/v1`), deployment configuration registers an **exact `POST` route** on the internal gateway:
  `/connectors/<sha256(canonical_url)>`
- The gateway rewrites authority and path to that single fixed backend and enables backend TLS.
- If a connector's URL is not pre-registered at the gateway, **no route exists** and the call cannot leave the cluster.

---

## Check Yourself

1. What two conditions must BOTH be true for `trusted-proxy` mode (`X-User-Id`) to be secure?
2. Why does Guild mint a 30-second single-use ticket (`POST /api/v1/ws/ticket`) before opening a WebSocket?
3. Why should a gateway always **strip** the caller's Keycloak Bearer token before forwarding a request to Slack or Grafana?
4. How does pre-registering `/connectors/<sha256(url)>` on an internal gateway reduce SSRF risk?

---

## Hands-On Now!

Run Lab 03 to see a live local header-spoofing exploit, fix it with a gateway trust boundary, and test a concurrent single-use approval receipt race:

```bash
node labs/lab03-gateway-trust-boundary.mjs
```
