#!/usr/bin/env node
/**
 * Lab 03: Gateway Trust Boundary, Header Spoofing Fix, and Concurrent Approval Race
 * Zero external dependencies — runs tiny ephemeral localhost HTTP servers and closes them cleanly.
 *
 * Run: node labs/lab03-gateway-trust-boundary.mjs
 */

import http from "node:http";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

function section(title) {
  console.log(`\n============================================================`);
  console.log(`  ${title}`);
  console.log(`============================================================`);
}

const b64url = (v) => Buffer.from(v).toString("base64url");
const hmacSecret = randomBytes(32);
const ISSUER = "https://idp.example.com/realms/corp";

function mintToken(sub, aud = "kagent-admission") {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "ID" }));
  const payload = b64url(JSON.stringify({ iss: ISSUER, sub, aud, exp: Math.floor(Date.now() / 1000) + 120 }));
  const sig = createHmac("sha256", hmacSecret).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${sig}`;
}

function verifyToken(authHeader, expectedAud) {
  if (!authHeader?.startsWith("Bearer ")) return null;
  const parts = authHeader.slice(7).split(".");
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;
  const expected = createHmac("sha256", hmacSecret).update(`${h}.${p}`).digest();
  const got = Buffer.from(s, "base64url");
  if (got.length !== expected.length || !timingSafeEqual(got, expected)) return null;
  const claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  if (claims.iss !== ISSUER || claims.aud !== expectedAud || Date.now() / 1000 >= claims.exp) return null;
  return claims;
}

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

// ---------------------------------------------------------------------------
// Backend in trusted-proxy mode (like kagent controller behind Agent Gateway)
// ---------------------------------------------------------------------------
const backend = http.createServer((req, res) => {
  const principal = req.headers["x-user-id"] ?? "(none)";
  const leakedAuth = req.headers["authorization"] ? "YES (BUG!)" : "no (stripped)";
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ backendSawPrincipal: principal, callerAuthLeakedToBackend: leakedAuth }));
});

// ---------------------------------------------------------------------------
// Hardened Agent Gateway (verifies token, strips caller headers, stamps X-User-Id)
// ---------------------------------------------------------------------------
let backendPort = 0;

const gateway = http.createServer((req, res) => {
  const claims = verifyToken(req.headers.authorization, "kagent-admission");
  if (!claims) {
    res.writeHead(401, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "valid signed token required at gateway" }));
    return;
  }

  // CRITICAL: Copy headers EXCEPT caller Authorization and ANY caller-supplied X-User-Id!
  const cleanHeaders = {};
  for (const [k, v] of Object.entries(req.headers)) {
    const lower = k.toLowerCase();
    if (lower === "authorization" || lower === "x-user-id" || lower === "host") continue;
    cleanHeaders[k] = v;
  }
  // Stamp verified canonical principal
  cleanHeaders["x-user-id"] = `human|${claims.iss}|${claims.sub}`;

  const proxyReq = http.request(
    { hostname: "127.0.0.1", port: backendPort, path: req.url, method: req.method, headers: cleanHeaders },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
      proxyRes.pipe(res);
    },
  );
  req.pipe(proxyReq);
});

// ---------------------------------------------------------------------------
// Single-use exact-call approval receipt processor (concurrency race test)
// ---------------------------------------------------------------------------
let upstreamWriteCount = 0;
const receipts = new Map([
  [
    "rcpt_991",
    {
      principal: `human|${ISSUER}|alice-uuid`,
      tool: "slack_post",
      canonicalArgs: JSON.stringify({ channel: "#ops", text: "deploy ok" }),
      status: "approved",
      claimed: false,
    },
  ],
]);

const approvalServer = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    const claims = verifyToken(req.headers.authorization, "mcp-org");
    if (!claims) {
      res.writeHead(401).end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    const principal = `human|${claims.iss}|${claims.sub}`;
    const receipt = receipts.get(body.receiptId);

    // Canonicalize keys (sorted) to compare exact effective arguments
    const canonicalArgs = JSON.stringify(
      Object.fromEntries(Object.entries(body.args).sort(([a], [b]) => a.localeCompare(b))),
    );

    if (!receipt || receipt.principal !== principal || receipt.tool !== body.tool) {
      res.writeHead(403).end(JSON.stringify({ error: "receipt_principal_or_tool_mismatch" }));
      return;
    }
    if (receipt.canonicalArgs !== canonicalArgs) {
      res.writeHead(403).end(JSON.stringify({ error: "changed_arguments_refused" }));
      return;
    }
    // Atomic single-threaded check-and-claim (represents PostgreSQL atomic UPDATE ... WHERE claimed_at IS NULL)
    if (receipt.claimed) {
      res.writeHead(409).end(JSON.stringify({ error: "receipt_replay_refused" }));
      return;
    }
    receipt.claimed = true;
    upstreamWriteCount += 1;
    res.writeHead(200).end(JSON.stringify({ ok: true, upstreamWriteCount }));
  });
});

async function main() {
  backendPort = await listen(backend);
  const gatewayPort = await listen(gateway);
  const approvalPort = await listen(approvalServer);

  try {
    section("PART 1: Why trusted-proxy Mode Needs NetworkPolicy + Header Stripping");

    // 1A. Direct call to backend (simulating missing NetworkPolicy!)
    const directSpoof = await fetch(`http://127.0.0.1:${backendPort}/sessions`, {
      headers: { "X-User-Id": `human|${ISSUER}|spoofed-ceo` },
    }).then((r) => r.json());
    console.log("1A. Attacker hits backend directly (NO NetworkPolicy) -> SPOOF SUCCEEDED (DANGER!):\n   ", directSpoof);

    // 1B. Attacker hits Agent Gateway without valid token
    const gwNoAuth = await fetch(`http://127.0.0.1:${gatewayPort}/sessions`, {
      headers: { "X-User-Id": `human|${ISSUER}|spoofed-ceo` },
    });
    console.log("1B. Attacker hits Gateway with spoofed X-User-Id & no JWT -> HTTP", gwNoAuth.status, await gwNoAuth.json());

    // 1C. Alice calls Gateway with her valid JWT AND tries injecting a spoofed X-User-Id
    const aliceToken = mintToken("alice-uuid", "kagent-admission");
    const gwStamped = await fetch(`http://127.0.0.1:${gatewayPort}/sessions`, {
      headers: {
        Authorization: `Bearer ${aliceToken}`,
        "X-User-Id": `human|${ISSUER}|spoofed-ceo`,
      },
    }).then((r) => r.json());
    console.log("1C. Alice sends valid JWT + spoofed X-User-Id -> Gateway STRIPPED both & stamped Alice:\n   ", gwStamped);

    section("PART 2: Exact-Call Approval — Tampered Args & 6-Way Concurrent Replay Race");

    const aliceMcpToken = mintToken("alice-uuid", "mcp-org");

    // 2A. Try mutating one argument ("#public" instead of "#ops")
    const tamperedResp = await fetch(`http://127.0.0.1:${approvalPort}/tools/call`, {
      method: "POST",
      headers: { Authorization: `Bearer ${aliceMcpToken}`, "content-type": "application/json" },
      body: JSON.stringify({
        receiptId: "rcpt_991",
        tool: "slack_post",
        args: { channel: "#public", text: "deploy ok" },
      }),
    });
    console.log("2A. Changed argument (#public != #ops) -> HTTP", tamperedResp.status, await tamperedResp.json());

    // 2B. Fire 6 concurrent retries with exact arguments (note reversed key order: text before channel -> canonicalizes equal!)
    const attempts = Array.from({ length: 6 }, () =>
      fetch(`http://127.0.0.1:${approvalPort}/tools/call`, {
        method: "POST",
        headers: { Authorization: `Bearer ${aliceMcpToken}`, "content-type": "application/json" },
        body: JSON.stringify({
          receiptId: "rcpt_991",
          tool: "slack_post",
          args: { text: "deploy ok", channel: "#ops" },
        }),
      }).then(async (r) => ({ status: r.status, body: await r.json() })),
    );
    const results = await Promise.all(attempts);
    const wins = results.filter((r) => r.status === 200).length;
    const replays = results.filter((r) => r.status === 409).length;

    console.log(`2B. 6 concurrent retries against one approved receipt:`);
    console.log(`    Dispatched wins (HTTP 200):   ${wins}`);
    console.log(`    Replay denials (HTTP 409):    ${replays}`);
    console.log(`    Total upstream writes:        ${upstreamWriteCount} (MUST be exactly 1!)`);
  } finally {
    backend.close();
    gateway.close();
    approvalServer.close();
  }

  console.log("\nLab 03 complete.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
