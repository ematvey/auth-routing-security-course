# Hands-On Local Labs

These three Node.js labs use **only built-in Node modules** (`node:crypto`, `node:http`, `node:zlib`).
You need no Docker, no Kubernetes cluster, and no `npm install`.

## How to Run

From the repository root:

1. **After Module 03 (JWT, JWKS, and S256 PKCE):**
   ```bash
   node labs/lab01-jwt-and-pkce.mjs
   ```
   Demonstrates:
   - Creating and verifying an HS256 JWT (like Guild's OIDC `state` token) with constant-time signature checks.
   - Generating an RSA keypair (like Keycloak's JWKS), signing an RS256 token, and proving that tampering, wrong `aud`, or expired `exp` fail verification.
   - Computing an S256 PKCE `code_verifier` and `code_challenge`, and proving a stolen `code` fails without the verifier.

2. **After Module 05 (SAML 2.0 Assertions and SCIM 2.0 Offboarding):**
   ```bash
   node labs/lab02-saml-and-scim-inspector.mjs
   ```
   Demonstrates:
   - Base64-decoding a realistic SAML 2.0 `SAMLResponse` XML payload and extracting `Issuer`, `NameID`, `Audience`, `InResponseTo`, and `AttributeStatement`.
   - Simulating an active employee session, then pushing a `SCIM 2.0 PATCH active: false` offboarding event that bumps `auth_generation` and instantly kills every existing session and API key.

3. **After Module 07 (Gateway Trust Boundary, Header Spoofing, and Concurrent Approval Race):**
   ```bash
   node labs/lab03-gateway-trust-boundary.mjs
   ```
   Demonstrates:
   - Spinning up a tiny local backend in `trusted-proxy` mode and showing how an attacker spoofs `X-User-Id` if the backend is reachable directly or if a buggy proxy fails to strip headers.
   - Fixing the boundary with a gateway that verifies a signed token, strips incoming `X-User-Id`, and stamps the verified canonical principal `human|<iss>|<sub>`.
   - Firing 6 concurrent HTTP retries carrying the exact same approved single-use receipt and confirming **exactly 1 write** executes while 5 fail as replay denials.
