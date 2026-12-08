# Technical Glossary

Every term below has one fixed meaning throughout this course.

## Identity and Access Fundamentals

| Term | Definition |
| --- | --- |
| **Access Token** | A credential that lets a client call a protected API with specific scopes and audience. |
| **Actor** | A running hosted agent workload (for example, a kagent sandbox) that executes tools on behalf of a Member. |
| **Actor JWT** | A short-lived signed JSON Web Token that proves which Actor and Session sent a request. |
| **Assertion** | A signed statement from an Identity Provider about a user's identity or attributes (most common in SAML 2.0). |
| **Audience (`aud`)** | The exact target service or resource that is allowed to accept a token. |
| **Auth Generation** | A counter stored on a user record and stamped on every issued session, API key, and pairing token. Increasing it revokes all older credentials at once. |
| **Authentication (AuthN)** | The process that verifies who the caller is. |
| **Authorization (AuthZ)** | The process that decides what an authenticated caller is allowed to do. |
| **Bearer Token** | Any secret string whose possession grants access ("whoever bears this token gets in"). |
| **Canonical Principal** | One stable, unique identifier string for a human across all services, such as `human|<issuer>|<sub>`. |
| **Claim** | One key-value fact inside a token (for example, `iss`, `sub`, `aud`, `exp`, `email_verified`). |
| **Confidential Client** | An OAuth client that runs on a trusted server and can safely keep a `client_secret`. |
| **Credential** | Proof presented by a caller (password, session token, JWT, API key, or TLS client certificate). |
| **Delegation** | One service or Actor acting on behalf of a human user with limited scope and clear audit attribution. |
| **Identity Broker** | A middle identity system (such as Keycloak) that connects applications to one or more external Identity Providers. |
| **Identity Provider (IdP)** | The authority that authenticates users and issues identity assertions or tokens (such as Keycloak, Okta, Microsoft Entra ID, or Google). |
| **ID Token** | An OIDC signed JWT that proves a user signed in and tells the client who the user is. It is not a general API access token unless an admission gateway explicitly requires it. |
| **Impersonation** | Acting completely as another user without recording a separate acting workload. |
| **Issuer (`iss`)** | The unique URL of the authority that created and signed a token. |
| **JIT Provisioning** | "Just-in-Time" account creation: creating a local user record when the user signs in for the first time via OIDC or SAML. |
| **JWKS** | JSON Web Key Set. A public JSON endpoint (`/.well-known/jwks.json` or similar) that publishes public keys used to verify token signatures. |
| **JWT** | JSON Web Token. A compact, URL-safe, three-part string (`header.payload.signature`) that carries JSON claims and a signature. |
| **Opaque Token** | A random secret string that carries no readable claims. The server must look it up in a database or introspection endpoint. |
| **Origin** | The tuple `(scheme, host, port)` of a web address, such as `https://guild.example.com:443`. |
| **Principal** | The verified identity (human or workload) that a system uses to make authorization decisions. |
| **Public Client** | An OAuth client that runs on a user's device (browser SPA, desktop app, CLI) and cannot safely hold a `client_secret`. |
| **Refresh Token** | A longer-lived credential used to obtain fresh Access Tokens or ID Tokens from the IdP without prompting the user again. |
| **Relying Party (RP)** | OIDC name for the application that trusts the IdP to authenticate the user. |
| **Scope** | A named permission boundary requested by a client (for example, `openid`, `email`, `offline_access`). |
| **Service Provider (SP)** | SAML 2.0 name for the application that trusts the IdP to authenticate the user. |
| **Session** | Server-tracked state for one logged-in client, linked to a session cookie or opaque bearer token. |
| **Subject (`sub`)** | The unique, immutable identifier for a user inside one Issuer. |

## Protocols and Standards

| Term | Definition |
| --- | --- |
| **CORS** | Cross-Origin Resource Sharing. Browser rules that control whether JavaScript on Origin A can read HTTP responses from Origin B. |
| **CSRF** | Cross-Site Request Forgery. An attack where a malicious web page tricks a victim's browser into sending an authenticated request (usually via cookies) to another site. |
| **MCP** | Model Context Protocol. A JSON-RPC protocol that lets AI clients and agents discover and call external tools. |
| **mTLS** | Mutual TLS. TLS where both the server and the client present X.509 certificates to verify each other. |
| **OAuth 2.0** | An authorization framework that lets a client obtain scoped tokens to access resources without handling the user's password. |
| **OIDC** | OpenID Connect. A modern JSON/JWT identity layer built on top of OAuth 2.0. |
| **PKCE (S256)** | Proof Key for Code Exchange. A cryptographic challenge/verifier pair (`SHA-256`) that binds an OAuth authorization code to the exact client that started login. |
| **RFC 8693 (Token Exchange)** | Standard OAuth 2.0 grant (`urn:ietf:params:oauth:grant-type:token-exchange`) that swaps an incoming token for a narrower token with a specific target audience. |
| **RFC 9728 (Protected Resource Metadata)** | Standard metadata document (`/.well-known/oauth-protected-resource`) that tells an OAuth/MCP client which Authorization Server protects a resource. |
| **SAML 2.0** | Security Assertion Markup Language 2.0. An XML-based enterprise Single Sign-On standard. |
| **SCIM 2.0** | System for Cross-domain Identity Management 2.0. A REST JSON protocol for pushing user and group create, update, and deactivate events from an IdP/directory to an app. |
| **SSRF** | Server-Side Request Forgery. An attack that tricks a server into sending HTTP requests to internal addresses or private cloud metadata endpoints. |
| **TLS** | Transport Layer Security. Encryption and server authentication for network connections (HTTPS). |

## Routing, Gateway, and Infrastructure Terms

| Term | Definition |
| --- | --- |
| **Agent Gateway** | The shared proxy and policy enforcement layer that verifies callers, routes model and MCP traffic, filters tools, runs guardrails, and injects upstream credentials. |
| **Egress Gateway** | An outbound proxy that controls where a sandboxed workload can connect and injects workload credentials (such as Actor JWTs) on allowed destinations. |
| **Gateway API** | The Kubernetes resource model (`Gateway`, `HTTPRoute`, listeners, policies) used to route and secure HTTP/gRPC traffic. |
| **Listener** | One port/protocol entry point on a gateway with its own TLS, identity, and routing rules. |
| **NetworkPolicy** | A Kubernetes firewall rule that controls which Pods can open TCP connections to which other Pods. |
| **Reverse Proxy** | A server that sits in front of backend services, terminates TLS, routes paths, and forwards requests. |
| **Trust Boundary** | A border where data or requests move from a less-trusted zone to a more-trusted zone. Every boundary must verify inputs and strip spoofable headers. |
| **Trusted-Proxy Mode** | A backend mode where the backend trusts an identity header (such as `X-User-Id`) because the network guarantees that only a verified gateway can reach that backend. |
