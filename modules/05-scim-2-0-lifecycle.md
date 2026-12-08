# Module 05: SCIM 2.0 — User and Group Lifecycle

**Prerequisites:** [Module 03](03-oidc-identity-layer.md), [Module 04](04-saml-2-0.md).
**Goal:** Understand what SCIM 2.0 is (and is NOT), why SAML/OIDC login cannot solve offboarding by itself, and how SCIM keeps users and teams synchronized.

---

## Core Idea in 3 Sentences

1. **SCIM 2.0 (System for Cross-domain Identity Management)** is **not** a login protocol; it is a **REST JSON API** that pushes user and group changes from an IdP (like Okta or Entra ID) into your application.
2. SAML and OIDC only tell your app about a user **at the exact moment they click Sign In**, so your app has no idea when an employee joins a team or gets fired until they try to log in again.
3. SCIM closes that gap by letting the company's HR/IdP directory create users, update team memberships, and deactivate accounts **immediately in the background**.

---

## 1. The Problem That SAML and OIDC Cannot Solve Alone

Imagine your company uses **OIDC** or **SAML** with **JIT (Just-in-Time) Provisioning**:

- **Problem 1 — Pre-provisioning:** Alice starts Monday. Her manager wants to add Alice to the `finance` team and assign her an Agent on Friday before she arrives. With JIT only, Alice's account does not exist in the app until she logs in for the first time.
- **Problem 2 — Group / Team drift:** Alice moves from `engineering` to `sales` at 11:00 AM. Her active session lasts 30 days. With SAML/OIDC alone, the app never hears about the team move until her next login.
- **Problem 3 — Offboarding (The Big Security Gap):** Bob is terminated at 2:00 PM. IT disables Bob in Okta/Entra ID.
  - Bob cannot start a **new** login.
  - **HOWEVER**, Bob already holds an active 30-day session cookie and an API key in your app!
  - Unless your app either (a) receives a **SCIM deactivation push** or (b) periodically rechecks Bob's refresh token at the IdP, Bob keeps using your app for days!

---

## 2. How SCIM 2.0 Works

SCIM 2.0 (RFC 7643 & RFC 7644) defines a standard set of REST JSON endpoints that the **app** (or **Keycloak**) exposes, and the **corporate IdP** calls whenever the directory changes.

```mermaid
sequenceDiagram
    participant HR as HR System (Workday / BambooHR)
    participant Dir as Corporate IdP (Okta / Entra ID)
    participant App as App or Keycloak SCIM Endpoint

    Note over HR,Dir: Bob leaves the company at 14:00
    HR->>Dir: Terminate Bob
    Dir->>App: PATCH /scim/v2/Users/u-bob-42<br/>Authorization: Bearer <scim-token><br/>{"Operations":[{"op":"replace","path":"active","value":false}]}
    Note over App: 1. Mark Bob inactive<br/>2. Bump Bob's auth_generation<br/>3. Revoke all sessions, API keys, and active sockets
    App-->>Dir: 200 OK (active: false)
```

Notice the direction of traffic!

- **OIDC / SAML:** User's browser -> App -> IdP -> App (triggered by **human login**).
- **SCIM:** IdP -> App (triggered by **admin/HR directory changes**, server-to-server, zero human browser involved).

---

## 3. Core SCIM 2.0 Endpoints and Payloads

SCIM 2.0 has two main resource types: **`/Users`** and **`/Groups`**.

### 3.1 Create a User (`POST /scim/v2/Users`)

```http
POST /scim/v2/Users HTTP/1.1
Host: guild.example.com
Authorization: Bearer scim_secret_token...
Content-Type: application/scim+json

{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "externalId": "emp-9042",
  "userName": "alice@example.com",
  "name": {
    "givenName": "Alice",
    "familyName": "Smith"
  },
  "emails": [
    { "value": "alice@example.com", "primary": true }
  ],
  "active": true
}
```

Key fields:

- **`externalId`**: The IdP's stable ID for this person (crucial for matching even if `userName`/email changes later).
- **`id`**: The app's own generated ID returned to the IdP so future `PATCH`/`DELETE` calls target `/scim/v2/Users/<id>`.
- **`active`**: `true` or `false`. Most IdPs **deactivate** (`active: false`) rather than hard-delete users, so audit logs and owned records stay intact!

### 3.2 Deactivate a User (`PATCH /scim/v2/Users/{id}`)

```http
PATCH /scim/v2/Users/8d4c91f2 HTTP/1.1
Authorization: Bearer scim_secret_token...
Content-Type: application/scim+json

{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    {
      "op": "replace",
      "path": "active",
      "value": false
    }
  ]
}
```

### 3.3 Sync Group Membership (`PATCH /scim/v2/Groups/{id}`)

```http
PATCH /scim/v2/Groups/grp-eng HTTP/1.1
Authorization: Bearer scim_secret_token...
Content-Type: application/scim+json

{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    {
      "op": "add",
      "path": "members",
      "value": [{ "value": "8d4c91f2", "display": "alice@example.com" }]
    }
  ]
}
```

---

## 4. How SAML/OIDC and SCIM Work Together

Think of them as two halves of enterprise identity management:

| Job | Protocol | Trigger |
| --- | --- | --- |
| **Authentication (Sign In)** | OIDC or SAML 2.0 | Human opens app and logs in |
| **Provisioning & Offboarding (Lifecycle)** | SCIM 2.0 | HR/IT adds user, changes team, or disables user |

### What If You Do Not Have SCIM Yet?

Look at how **Guild** handles offboarding even without a live SCIM feed (`apps/server/src/platform/idp-recheck.ts` and `docs/adr/0005-direct-corporate-mcp.md`):

1. **Refresh-token recheck:** On user activity intervals, Guild replays the user's encrypted OIDC refresh token against Keycloak/Google. When the IdP returns `invalid_grant`, Guild bumps `auth_generation` and revokes every session, API key, and active WebSocket.
2. **ADR 0005 note:** In the shared Agent Gateway pilot, team memberships currently come from installation policy sync, with a full corporate directory feed (SCIM / directory sync) explicitly noted as a future integration layer.
3. **Important difference:** Activity recheck revokes a disabled user within one recheck interval (minutes) *when they are active*, whereas SCIM pushes deactivation immediately *even before they make another request* and keeps team lists synchronized for access lists and approvals.

---

## 5. SCIM Security Nuances

1. **Protect the SCIM bearer token strictly:** Anyone holding the SCIM API token can create users, put themselves in the `admins` group, or deactivate everyone. Use short-lived OAuth client credentials where supported, restrict network access, and rotate static SCIM tokens regularly.
2. **Never let SCIM overwrite protected admin locks accidentally:** Remember Guild's invariant — the last admin of an org cannot be demoted or deleted.
3. **Deactivation must trigger credential revocation:** Setting `active = false` in the `users` table does nothing if existing sessions are not invalidated (via `auth_generation` bump) and live WebSockets are not closed!

---

## Check Yourself

1. Is SCIM used when a human clicks "Sign in with SSO"? Explain.
2. Why do enterprises usually send `PATCH active: false` instead of `DELETE /scim/v2/Users/{id}`?
3. Explain two ways an app can detect that an employee was fired in the corporate IdP: one push-based (SCIM) and one pull-based (OIDC refresh recheck).
4. Why is `externalId` important in SCIM payloads?

---

## Hands-On Now!

Run Lab 02 to inspect a real decoded SAML 2.0 Assertion XML and watch a SCIM 2.0 offboarding + `auth_generation` revocation simulation:

```bash
node labs/lab02-saml-and-scim-inspector.mjs
```
