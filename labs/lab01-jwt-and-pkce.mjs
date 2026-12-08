#!/usr/bin/env node
/**
 * Lab 01: JWT (HS256 & RS256/JWKS) + S256 PKCE
 * Zero external dependencies — uses only Node.js built-in node:crypto.
 *
 * Run: node labs/lab01-jwt-and-pkce.mjs
 */

import {
  createHash,
  createHmac,
  createSign,
  createVerify,
  generateKeyPairSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

const b64url = (input) => Buffer.from(input).toString("base64url");
const fromB64urlJson = (part) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));

function section(title) {
  console.log(`\n============================================================`);
  console.log(`  ${title}`);
  console.log(`============================================================`);
}

// ---------------------------------------------------------------------------
// Part 1: HS256 JWT (Symmetric — like Guild's OIDC state JWT)
// ---------------------------------------------------------------------------
section("PART 1: HS256 JWT (Symmetric Signing, Same-Server Verification)");

const serverSecret = randomBytes(32);

function signHs256(claims, secret) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const sig = createHmac("sha256", secret).update(signingInput).digest("base64url");
  return `${signingInput}.${sig}`;
}

function verifyHs256(token, secret) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed JWT");
  const [headerPart, payloadPart, sigPart] = parts;
  const header = fromB64urlJson(headerPart);
  if (header.alg !== "HS256") throw new Error(`unexpected alg: ${header.alg}`);

  const expected = createHmac("sha256", secret).update(`${headerPart}.${payloadPart}`).digest();
  const actual = Buffer.from(sigPart, "base64url");
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    throw new Error("signature mismatch");
  }
  const claims = fromB64urlJson(payloadPart);
  if (typeof claims.exp !== "number" || Date.now() / 1000 > claims.exp) {
    throw new Error("token expired");
  }
  return claims;
}

const stateJwt = signHs256(
  {
    org: "00000000-0000-0000-0000-000000000001",
    app: "https://guild.example.com",
    nonce: randomBytes(16).toString("hex"),
    exp: Math.floor(Date.now() / 1000) + 600,
  },
  serverSecret,
);

console.log("Signed HS256 state JWT:\n ", stateJwt);
console.log("Decoded payload (anyone can read Base64URL without the secret!):\n ", fromB64urlJson(stateJwt.split(".")[1]));
console.log("Verify valid HS256 token -> PASS:", verifyHs256(stateJwt, serverSecret).app);

// Tamper test: change one character in payload
const [h, p, s] = stateJwt.split(".");
const tamperedPayload = b64url(JSON.stringify({ ...fromB64urlJson(p), app: "https://evil.example.org" }));
const tamperedJwt = `${h}.${tamperedPayload}.${s}`;
try {
  verifyHs256(tamperedJwt, serverSecret);
  console.error("UNEXPECTED: tampered token passed!");
} catch (err) {
  console.log("Verify tampered payload -> REFUSED (expected):", err.message);
}

// ---------------------------------------------------------------------------
// Part 2: RS256 JWT + JWKS (Asymmetric — like Keycloak -> Agent Gateway)
// ---------------------------------------------------------------------------
section("PART 2: RS256 JWT + JWKS (IdP Signs Private Key, Gateway Verifies Public Key)");

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwkPublic = { ...publicKey.export({ format: "jwk" }), kid: "kc-key-2026-01", use: "sig", alg: "RS256" };
const jwks = { keys: [jwkPublic] };
console.log("Published JWKS entry (public key only — safe to expose at /.well-known/certs):\n ", {
  kty: jwkPublic.kty,
  kid: jwkPublic.kid,
  alg: jwkPublic.alg,
  use: jwkPublic.use,
});

function signRs256(claims, privKey, kid) {
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
  const payload = b64url(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const signer = createSign("RSA-SHA256");
  signer.update(signingInput);
  const sig = signer.sign(privKey).toString("base64url");
  return `${signingInput}.${sig}`;
}

function verifyGatewayJwt(token, expectedIssuer, expectedAudience, pubKey) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed JWT");
  const [headerPart, payloadPart, sigPart] = parts;
  const header = fromB64urlJson(headerPart);
  if (header.alg !== "RS256") throw new Error(`disallowed alg: ${header.alg}`);

  const verifier = createVerify("RSA-SHA256");
  verifier.update(`${headerPart}.${payloadPart}`);
  const ok = verifier.verify(pubKey, Buffer.from(sigPart, "base64url"));
  if (!ok) throw new Error("invalid RS256 signature");

  const claims = fromB64urlJson(payloadPart);
  if (claims.iss !== expectedIssuer) throw new Error(`wrong iss: ${claims.iss}`);
  const audList = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (audList.length !== 1 || audList[0] !== expectedAudience) {
    throw new Error(`audience mismatch: got ${JSON.stringify(claims.aud)}, want "${expectedAudience}"`);
  }
  if (typeof claims.exp !== "number" || Date.now() / 1000 >= claims.exp) {
    throw new Error("token expired");
  }
  return claims;
}

const ISSUER = "https://idp.example.com/realms/corp";
const now = Math.floor(Date.now() / 1000);

const orgMcpJwt = signRs256(
  {
    iss: ISSUER,
    sub: "f47ac10b-58cc-4372-a567-0e02b2c3d479",
    aud: "mcp-org-gateway",
    scope: "mcp:org:read",
    iat: now,
    exp: now + 300,
  },
  privateKey,
  jwks.keys[0].kid,
);

const verified = verifyGatewayJwt(orgMcpJwt, ISSUER, "mcp-org-gateway", publicKey);
console.log(
  "Agent Gateway verified Org MCP JWT -> PASS! Canonical principal:",
  `human|${verified.iss}|${verified.sub}`,
);

// Confused-deputy test: try replaying the Org MCP JWT against the Personal MCP Gateway!
try {
  verifyGatewayJwt(orgMcpJwt, ISSUER, "mcp-personal-gateway", publicKey);
  console.error("UNEXPECTED: wrong audience passed!");
} catch (err) {
  console.log("Replay Org MCP JWT at Personal MCP Gateway -> REFUSED (expected):", err.message);
}

// ---------------------------------------------------------------------------
// Part 3: OAuth 2.0 S256 PKCE Proof
// ---------------------------------------------------------------------------
section("PART 3: OAuth 2.0 S256 PKCE (Binding Authorization Code to Client)");

const codeVerifier = randomBytes(32).toString("base64url");
const codeChallenge = createHash("sha256").update(codeVerifier).digest("base64url");

console.log("1. Client keeps secret code_verifier locally:\n  ", codeVerifier);
console.log("2. Client sends SHA-256 code_challenge in browser /authorize URL:\n  ", codeChallenge);

// Authorization Server stores codeChallenge alongside the one-time authorization code
const savedChallenge = codeChallenge;

function redeemAuthCode(presentedVerifier) {
  const computed = createHash("sha256").update(presentedVerifier).digest("base64url");
  return timingSafeEqual(Buffer.from(computed), Buffer.from(savedChallenge));
}

console.log("3. Real client sends code + code_verifier -> PASS:", redeemAuthCode(codeVerifier));

const attackerGuess = randomBytes(32).toString("base64url");
console.log("4. Attacker steals code from browser and guesses verifier -> PASS:", redeemAuthCode(attackerGuess));

console.log("\nLab 01 complete. Every check behaved as expected.");
