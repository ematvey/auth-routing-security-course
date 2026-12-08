# Cheatsheet: Full Stack Auth and Routing Map

Watch how the **credential changes at every trust boundary**. No single credential crosses the whole diagram.

```mermaid
flowchart TB
    subgraph External["External / User Devices"]
        Browser["Browser / Tauri Desktop"]
        CLI["Claude Code / Codex CLI"]
        CorpIdP["Upstream Corporate IdP<br/>(Google OIDC / Okta SAML / Entra SCIM)"]
    end

    subgraph Identity["Identity Control Plane"]
        KC["Keycloak Realm<br/>Issuer: https://idp.example.com/realms/corp<br/>Principal: human|<iss>|<sub>"]
    end

    subgraph Ingress["Network Boundaries"]
        PublicProxy["Public HTTPS Reverse Proxy"]
        Tailnet["Private Tailnet Ingress<br/>(Corp MCP + Operator Admin)"]
    end

    subgraph DataPlane["Cluster Data Plane"]
        Guild["Guild Server<br/>(Work /api/v1/work & Control /api/v1/control)"]
        GW["Shared Agent Gateway<br/>(Listeners: Admission :4007, Org MCP, Actor MCP, Workloads)"]
        Kagent["kagent Controller<br/>(trusted-proxy mode: X-User-Id)"]
        Sandbox["Hosted Actor Sandbox<br/>(Zero secrets inside)"]
        Egress["Substrate Egress Gateway<br/>(Injects Actor JWT)"]
        Resolver["actor-identity-resolver"]
        Approvals["ExtMCP Approval Processor<br/>+ HTTPS Approval Page + PG"]
        Vendors["Upstream Connectors<br/>(Grafana, Slack, Firecrawl, Hindsight, Personal Broker)"]
    end

    CorpIdP <-->|"SAML / OIDC Broker<br/>+ SCIM Lifecycle"| KC
    Browser -->|"1. OIDC + S256 PKCE"| KC
    Browser -->|"2. Opaque Session Bearer<br/>+ 30s WS Connect Ticket"| PublicProxy --> Guild

    Guild -->|"3. Signed OIDC ID Token<br/>(typ == ID)"| GW
    GW -->|"4. Strips JWT<br/>Stamps X-User-Id"| Kagent
    Kagent --> Sandbox

    Sandbox -->|"5. Authorization: actor<br/>(non-secret placeholder)"| Egress
    Egress -->|"6. Signed Actor JWT<br/>(destination audience)"| GW
    GW <-->|"7. Verify Actor -> Session -> Principal"| Resolver
    Resolver <-->|"gRPC ResolveAgentIdentity"| Kagent

    CLI -->|"8. RFC 9728 + S256 PKCE"| KC
    CLI -->|"9. Scoped Keycloak JWT<br/>(aud = org-mcp)"| Tailnet --> GW

    GW <-->|"10. mTLS + NetworkPolicy<br/>Exact-call receipt claim"| Approvals
    GW -->|"11. Strips caller JWT<br/>Injects K8s Secret / Vendor Grant"| Vendors
```

## Quick Rule Check at Each Numbered Hop

- **Hop 1–2:** Browser gets an opaque Guild session (revoked via `auth_generation`) and a 30s single-use WebSocket ticket.
- **Hop 3–4:** Agent Gateway verifies the signed ID token, strips it, and stamps `X-User-Id`. NetworkPolicy blocks anyone else from reaching kagent directly.
- **Hop 5–7:** Sandbox holds zero secrets. Egress injects a destination-scoped Actor JWT. Receiver verifies it via kagent gRPC (never trusts decoded claims alone).
- **Hop 8–9:** Direct CLIs authenticate against the exact same Keycloak realm and resolve to the exact same `human|<iss>|<sub>` principal as Guild.
- **Hop 10:** Writes pause for exact-call approval; PostgreSQL claims the receipt atomically once.
- **Hop 11:** Caller tokens never leave the gateway to third-party vendors; gateway substitutes the scoped upstream credential.
