# Auth, Routing, and Security: Ground-Up Course

This course teaches authentication, authorization, routing, and security from first principles.
It starts with plain HTTP requests and builds up to enterprise identity systems and multi-hop agent gateways.

Every lesson uses **ASD-STE100 (Simplified Technical English)** rules.
Each sentence states one clear fact or one clear action.
All technical terms have one fixed meaning in [GLOSSARY.md](GLOSSARY.md).

---

## Who This Course Is For

Use this course if you want to understand:

1. How browsers, CLIs, APIs, and proxies prove identity.
2. What **OAuth 2.0**, **OIDC**, **SAML 2.0**, and **SCIM 2.0** do, and how they differ.
3. How **Keycloak** works as an identity broker and token issuer.
4. How identity moves across reverse proxies, gateways, WebSockets, and internal services.
5. How non-human workloads (**Kubernetes ServiceAccounts**, **Actor JWTs**, **mTLS**) authenticate.
6. How a real system (Guild + Keycloak + Agent Gateway + kagent + MCP) enforces access and exact-call approvals.

---

## Course Map

Study the modules in order. Each module builds directly on the previous one.

| # | Module | Core Question It Answers | Est. Time |
| --- | --- | --- | --- |
| 00 | [Foundations: HTTP, TLS, and Trust Boundaries](modules/00-foundations-http-tls-trust.md) | Why can a server not trust headers from the internet? | 25 min |
| 01 | [AuthN, AuthZ, Sessions, and Tokens](modules/01-authn-authz-sessions-tokens.md) | What is the difference between a session, a JWT, and an API key? | 30 min |
| 02 | [OAuth 2.0 and PKCE](modules/02-oauth2-and-pkce.md) | How does an app get permission without seeing your password? | 35 min |
| 03 | [OIDC: The Identity Layer](modules/03-oidc-identity-layer.md) | How does an app learn who you are, and why is email unsafe as a key? | 35 min |
| 04 | [SAML 2.0](modules/04-saml-2-0.md) | How does XML-based enterprise SSO work, and how does it compare to OIDC? | 35 min |
| 05 | [SCIM 2.0: User and Group Lifecycle](modules/05-scim-2-0-lifecycle.md) | Why is SSO login not enough when an employee leaves a company? | 25 min |
| 06 | [Keycloak Deep Dive](modules/06-keycloak-deep-dive.md) | What do realms, clients, brokers, mappers, and scopes do inside Keycloak? | 40 min |
| 07 | [Passing Auth Across Hops and Routing](modules/07-passing-auth-and-routing.md) | How do gateways, headers, WebSocket tickets, and network policies protect routes? | 40 min |
| 08 | [Token Exchange (RFC 8693) and MCP OAuth](modules/08-token-exchange-and-mcp-oauth.md) | How do you swap one token for a narrower token, and how do CLI tools sign in to MCP? | 35 min |
| 09 | [Workload Identity, Actor JWTs, and mTLS](modules/09-workload-actor-identity-mtls.md) | How do pods, sandboxes, and gateways prove who they are without a human? | 35 min |
| 10 | [Authorization, Approvals, and Audit](modules/10-authorization-approvals-audit.md) | How do access lists, tool ceilings, and single-use approval receipts stop misuse? | 35 min |
| 11 | [End-to-End Architecture Traces](modules/11-end-to-end-architecture-traces.md) | What happens to every header and token during real flows in Guild? | 40 min |

---

## Hands-On Labs and Reference Material

- **Glossary:** [GLOSSARY.md](GLOSSARY.md) — fixed definitions for every technical term.
- **Writing Standard:** [STE100-STYLE.md](STE100-STYLE.md) — the ASD-STE100 rules used in this course.
- **Cheatsheets:**
  - [Protocol Comparison Matrix](cheatsheets/protocols-comparison.md)
  - [Full Stack Auth Flow Map](cheatsheets/auth-flow-map.md)
- **Runnable Local Labs (Node.js, zero external dependencies):**
  - [Labs Guide](labs/README.md)
  - `node labs/lab01-jwt-and-pkce.mjs` — JWT signing, verification, and S256 PKCE math.
  - `node labs/lab02-saml-and-scim-inspector.mjs` — decode a SAML assertion and run a SCIM offboarding simulation.
  - `node labs/lab03-gateway-trust-boundary.mjs` — reproduce a header-spoofing attack, fix it at a gateway, and test a concurrent approval race.
- **Quizzes and Scenario Drills:** [labs/quizzes.md](labs/quizzes.md)

---

## How to Study Effectively

1. Read one module completely.
2. Trace every diagram with your finger from caller to destination.
3. Answer the **Check Yourself** questions at the end of the module before you look at [labs/quizzes.md](labs/quizzes.md).
4. Run the matching lab script in `labs/` after Modules 03, 05, and 07.
5. Keep [GLOSSARY.md](GLOSSARY.md) open when a term feels fuzzy.

---

## Progress Tracker

- [ ] Module 00 — Foundations: HTTP, TLS, and Trust Boundaries
- [ ] Module 01 — AuthN, AuthZ, Sessions, and Tokens
- [ ] Module 02 — OAuth 2.0 and PKCE
- [ ] Module 03 — OIDC: The Identity Layer
- [ ] Lab 01 — `node labs/lab01-jwt-and-pkce.mjs`
- [ ] Module 04 — SAML 2.0
- [ ] Module 05 — SCIM 2.0: User and Group Lifecycle
- [ ] Lab 02 — `node labs/lab02-saml-and-scim-inspector.mjs`
- [ ] Module 06 — Keycloak Deep Dive
- [ ] Module 07 — Passing Auth Across Hops and Routing
- [ ] Lab 03 — `node labs/lab03-gateway-trust-boundary.mjs`
- [ ] Module 08 — Token Exchange (RFC 8693) and MCP OAuth
- [ ] Module 09 — Workload Identity, Actor JWTs, and mTLS
- [ ] Module 10 — Authorization, Approvals, and Audit
- [ ] Module 11 — End-to-End Architecture Traces
- [ ] Final Review — [labs/quizzes.md](labs/quizzes.md)
