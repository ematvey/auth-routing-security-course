#!/usr/bin/env node
/**
 * Lab 02: SAML 2.0 Assertion Inspector & SCIM 2.0 Offboarding Simulator
 * Zero external dependencies — uses only Node.js built-ins.
 *
 * Run: node labs/lab02-saml-and-scim-inspector.mjs
 */

import { createHash, randomBytes } from "node:crypto";

function section(title) {
  console.log(`\n============================================================`);
  console.log(`  ${title}`);
  console.log(`============================================================`);
}

// ---------------------------------------------------------------------------
// Part 1: Decode and Inspect a SAML 2.0 HTTP-POST SAMLResponse
// ---------------------------------------------------------------------------
section("PART 1: Decoding a SAML 2.0 SAMLResponse (HTTP-POST Binding)");

const sampleSamlXml = `<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="_resp_88412"
                InResponseTo="_req_sp_5029"
                Destination="https://idp.example.com/realms/corp/broker/okta-saml/endpoint">
  <saml:Issuer>https://corp-okta.example.org/app/exk123/sso/saml</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
  <saml:Assertion ID="_assert_77319" IssueInstant="2026-12-08T18:00:00Z">
    <saml:Issuer>https://corp-okta.example.org/app/exk123/sso/saml</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">emp-alice-0042</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData InResponseTo="_req_sp_5029"
                                      Recipient="https://idp.example.com/realms/corp/broker/okta-saml/endpoint"
                                      NotOnOrAfter="2026-12-08T18:05:00Z"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="2026-12-08T17:59:00Z" NotOnOrAfter="2026-12-08T18:05:00Z">
      <saml:AudienceRestriction>
        <saml:Audience>https://idp.example.com/realms/corp</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>alice@example.com</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="groups">
        <saml:AttributeValue>engineering</saml:AttributeValue>
        <saml:AttributeValue>ops-readers</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`;

// On the wire, the IdP sends Base64(xml) inside an auto-submitting HTML form:
const wireSamlResponse = Buffer.from(sampleSamlXml, "utf8").toString("base64");
console.log("Wire SAMLResponse (first 80 chars of Base64 POST body):\n ", wireSamlResponse.slice(0, 80) + "...");

// Decode back to XML (NOTE: in production, ALWAYS verify the XML Digital Signature
// with a hardened SAML library / Keycloak before reading any field!)
const decodedXml = Buffer.from(wireSamlResponse, "base64").toString("utf8");

const grab = (re) => decodedXml.match(re)?.[1] ?? null;
const grabAll = (re) => [...decodedXml.matchAll(re)].map((m) => m[1]);

const parsed = {
  inResponseTo: grab(/InResponseTo="([^"]+)"/),
  destinationAcsUrl: grab(/Destination="([^"]+)"/),
  issuer: grab(/<saml:Issuer>([^<]+)<\/saml:Issuer>/),
  nameId: grab(/<saml:NameID[^>]*>([^<]+)<\/saml:NameID>/),
  audience: grab(/<saml:Audience>([^<]+)<\/saml:Audience>/),
  notOnOrAfter: grab(/Conditions[^>]*NotOnOrAfter="([^"]+)"/),
  email: grab(/Name="email"><saml:AttributeValue>([^<]+)<\/saml:AttributeValue>/),
  groups: grabAll(/Name="groups">([\s\S]*?)<\/saml:Attribute>/g)
    .flatMap((block) => [...block.matchAll(/<saml:AttributeValue>([^<]+)<\/saml:AttributeValue>/g)].map((m) => m[1])),
};

console.log("\nExtracted SAML Assertion fields (compare to OIDC JWT claims!):");
console.table([
  { saml_field: "Issuer", oidc_equivalent: "iss", value: parsed.issuer },
  { saml_field: "NameID", oidc_equivalent: "sub", value: parsed.nameId },
  { saml_field: "Audience", oidc_equivalent: "aud", value: parsed.audience },
  { saml_field: "Destination (ACS)", oidc_equivalent: "redirect_uri", value: parsed.destinationAcsUrl },
  { saml_field: "InResponseTo", oidc_equivalent: "state / nonce", value: parsed.inResponseTo },
  { saml_field: "NotOnOrAfter", oidc_equivalent: "exp", value: parsed.notOnOrAfter },
  { saml_field: "Attribute: email", oidc_equivalent: "email", value: parsed.email },
  { saml_field: "Attribute: groups", oidc_equivalent: "groups", value: parsed.groups.join(", ") },
]);

// ---------------------------------------------------------------------------
// Part 2: SCIM 2.0 Lifecycle + auth_generation Instant Offboarding
// ---------------------------------------------------------------------------
section("PART 2: SCIM 2.0 Offboarding vs Active Sessions (auth_generation)");

const sha256 = (s) => createHash("sha256").update(s).digest("hex");

// In-memory mini database simulating Guild's users + sessions + api_keys
const db = {
  users: new Map(),
  sessions: new Map(),
  apiKeys: new Map(),
};

function scimCreateUser(payload) {
  const id = `u_${randomBytes(4).toString("hex")}`;
  const user = {
    id,
    externalId: payload.externalId,
    email: payload.userName,
    active: payload.active,
    auth_generation: 1,
  };
  db.users.set(id, user);
  return user;
}

function issueSession(userId) {
  const user = db.users.get(userId);
  const rawToken = `g_sess_${randomBytes(12).toString("hex")}`;
  db.sessions.set(sha256(rawToken), { userId, auth_generation: user.auth_generation });
  return rawToken;
}

function issueApiKey(userId) {
  const user = db.users.get(userId);
  const rawKey = `g_key_${randomBytes(12).toString("hex")}`;
  db.apiKeys.set(sha256(rawKey), { userId, auth_generation: user.auth_generation });
  return rawKey;
}

function validateCredential(table, rawSecret) {
  const row = table.get(sha256(rawSecret));
  if (!row) return { ok: false, reason: "unknown credential" };
  const user = db.users.get(row.userId);
  if (!user || !user.active) return { ok: false, reason: "user deactivated" };
  if (row.auth_generation !== user.auth_generation) {
    return { ok: false, reason: `stale auth_generation (${row.auth_generation} != ${user.auth_generation})` };
  }
  return { ok: true, user: user.email };
}

function scimPatchUser(userId, patchPayload) {
  const user = db.users.get(userId);
  for (const op of patchPayload.Operations) {
    if (op.op === "replace" && op.path === "active") {
      user.active = Boolean(op.value);
      if (!user.active) {
        // Atomic revocation: bump auth_generation once to kill ALL credentials!
        user.auth_generation += 1;
      }
    }
  }
  return user;
}

// 1. HR/IdP provisions Bob via SCIM before Bob's first day
const bob = scimCreateUser({
  schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
  externalId: "emp-bob-0099",
  userName: "bob@example.com",
  active: true,
});
console.log("1. SCIM POST /scim/v2/Users created:", bob);

// 2. Bob signs in (browser session) and creates a personal API key
const bobSession = issueSession(bob.id);
const bobApiKey = issueApiKey(bob.id);
console.log("2. Bob's browser session check ->", validateCredential(db.sessions, bobSession));
console.log("   Bob's API key check         ->", validateCredential(db.apiKeys, bobApiKey));

// 3. Bob leaves the company! Corporate IdP sends SCIM PATCH active=false
console.log("\n3. Bob is terminated. Corporate IdP sends SCIM PATCH /scim/v2/Users/" + bob.id + " {active: false}...");
scimPatchUser(bob.id, {
  schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  Operations: [{ op: "replace", path: "active", value: false }],
});

// 4. Both existing credentials fail immediately!
console.log("4. Bob's existing 30-day session ->", validateCredential(db.sessions, bobSession));
console.log("   Bob's existing API key        ->", validateCredential(db.apiKeys, bobApiKey));

// 5. Even if Bob is later rehired (active=true), old stolen credentials STAY dead because auth_generation bumped!
console.log("\n5. Suppose Bob is rehired (active=true). Old stolen tokens still carry stale auth_generation=1:");
bob.active = true;
console.log("   Old stolen session ->", validateCredential(db.sessions, bobSession));
console.log("   Old stolen API key ->", validateCredential(db.apiKeys, bobApiKey));

console.log("\nLab 02 complete.");
