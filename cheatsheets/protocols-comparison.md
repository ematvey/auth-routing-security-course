# Cheatsheet: Identity and Auth Protocols Compared

Use this table to recall what each protocol does in 10 seconds.

| Protocol / Mechanism | Primary Job | Wire Format | Who Starts It? | Typical Lifetime | Can Revoke Instantly? | Where It Lives in Our Stack |
| --- | --- | --- | --- | --- | --- | --- |
| **OAuth 2.0 (+ PKCE)** | Delegated API authorization (Access Tokens without sharing passwords) | HTTP redirects + JSON `/token` | Client app or CLI | 1–5 min Access Token; longer Refresh Token | Refresh token: yes; JWT access token: wait for short `exp` | Keycloak <-> Guild, Claude Code, Codex, Personal MCP |
| **OIDC** | User login (Authentication on top of OAuth 2.0) | Signed JWT **ID Token** + `/userinfo` JSON | Client app or CLI | Short ID Token (minutes) | Refresh recheck (`invalid_grant`) revokes local session | Guild SSO login; kagent admission (`typ == "ID"`) |
| **SAML 2.0** | Enterprise browser SSO | Signed **XML Assertion** via HTML `POST` form | Browser -> SP (recommended) or IdP | One-time login assertion (5 min) -> app session | No back-channel API token; relies on app session / SCIM | Upstream corporate IdP (Okta/Entra) -> **Keycloak Broker** |
| **SCIM 2.0** | User and Group lifecycle sync (create, update teams, deactivate) | REST JSON (`/Users`, `/Groups`) | Corporate IdP / HR directory -> App | Immediate state push | **Yes!** Deactivation triggers instant revocation | Corporate directory -> Keycloak / App provisioning |
| **Opaque Session Token** | Browser / desktop app stateful login | Random string (stored SHA-256 hashed in DB) | App server after login | 30 days, sliding | **Yes!** Delete row or bump `auth_generation` | Browser & Tauri desktop <-> Guild `/api/v1/*` |
| **Connect Ticket** | Safe WebSocket upgrade auth | Random string in server RAM | Client via `POST /ws/ticket` | 30 seconds, single-use | Spent immediately on upgrade | Browser & desktop <-> Guild `/api/v1/ws` |
| **RFC 8693 Token Exchange** | Swap incoming token for narrower single-audience token | OAuth `POST /token` | Trusted backend / gateway | <= 5 minutes | Short `exp` | Guild / Gateway -> Keycloak -> MCP target audience |
| **RFC 9728 Metadata** | Automatic OAuth server discovery for MCP resources | `401 WWW-Authenticate` + `.well-known` JSON | MCP client on first call | Cached briefly | N/A (discovery only) | Agent Gateway MCP endpoints <-> Claude / Codex / Guild |
| **K8s ServiceAccount JWT** | Non-human Kubernetes Pod identity | Projected RS256 JWT (`sub`, `uid`, `aud`) | Kubelet / K8s API server | ~1 hour, auto-rotated | Delete Pod/SA (and UID changes on recreate!) | Internal cron/service workloads -> Agent Gateway |
| **Actor JWT** | Sandboxed AI agent identity (no secrets in sandbox) | Short-lived signed JWT injected by egress proxy | Substrate Egress Gateway | Short-lived per Turn/Session | Session ends or Agent disabled | Sandbox -> Egress -> Agent Gateway -> kagent gRPC |
| **mTLS** | Mutual cryptographic authentication on TCP/TLS | X.509 client & server certificates | Client opens TLS connection | Cert lifetime (rotated via Secrets) | Revoke/rotate trust root or block via NetworkPolicy | Agent Gateway <-> ExtMCP Approval Processor |
