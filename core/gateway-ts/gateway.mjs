#!/usr/bin/env node
/**
 * A second XCP gateway, in Node, written against the specification rather than
 * against the Python source.
 *
 * WHY THIS EXISTS
 * ---------------
 * The conformance suite was built to certify independent implementations and
 * had never faced one. A suite that only ever runs against the implementation
 * it was written alongside is not a specification instrument — it is a
 * regression test with ambitions. This is the control.
 *
 * It is deliberately written from `docs/protocol.md` and the conformance
 * clauses, not by porting Python. Where the two disagree, the disagreement is
 * the finding.
 *
 * One dependency, for signatures (see README.md), so it can be audited in one
 * sitting. Install it once with `npm ci --ignore-scripts` in this directory.
 *
 *     node core/gateway-ts/gateway.mjs            # port 8080
 *     XCP_PORT=8099 node core/gateway-ts/gateway.mjs
 */
import { createServer } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { createHash, timingSafeEqual } from "node:crypto";
import { SharedStateDown, sharedFrom } from "./state.mjs";
import { limitConnections, trustFrom } from "./trust.mjs";

const PORT = Number(process.env.XCP_PORT || 8080);
const POSTURE = process.env.XCP_POSTURE || "enforce";
const GATEWAY_ID = process.env.XCP_GATEWAY_ID || "gw-node";
const RATE_LIMIT = process.env.XCP_RATE_LIMIT !== "0";
const ADMIN_TOKEN = process.env.XCP_ADMIN_TOKEN || "";
const UPSTREAMS = JSON.parse(process.env.XCP_UPSTREAMS || "{}");

// Signed mandates, the caller's certificate, and tiers. A mistake here stops the
// start: a control that is configured and not working is worse than none.
const TRUST = trustFrom();
// With XCP_SHARED_STATE several gateways count as one; see state.mjs.
const SHARED = await sharedFrom();
if (TRUST.standing) TRUST.standing.shared = SHARED;
// Agents a person revoked. An agent must not be able to open its way back in.
const revoked = new Set();
const isRevoked = async (fp) => revoked.has(fp) || Boolean(await SHARED?.revoked(fp));
async function revoke(fp) {
  revoked.add(fp);
  await SHARED?.revoke(fp);
}

const PROTOCOL_VERSIONS = ["0.1", "0.2"];
const PROTOCOL_CURRENT = "0.2";
const FEATURES = ["session", "mandate", "stateless", "limits"];

// ── session registry ───────────────────────────────────────────────────────
// Bindings are capped at seven days by the protocol, so expiry is not optional.
const bindings = new Map();           // footprint -> binding

async function bind({ agentId, chainId, footprint, tier, mandateRoot, rails }) {
  const b = {
    agentId, chainId, footprint,
    tier: tier || "A0xH0",
    mandateRoot: mandateRoot || "0x" + "00".repeat(32),
    rails: rails ?? 0b0011,
    notAfter: Math.floor(Date.now() / 1000) + 7 * 86400,
    revoked: false,
  };
  if (SHARED) await SHARED.open(footprint.toLowerCase(), b, 7 * 86400);
  else bindings.set(footprint.toLowerCase(), b);
  return b;
}

async function verify(footprint) {
  const fp = String(footprint || "").toLowerCase();
  if (await isRevoked(fp)) return null;
  const b = SHARED ? await SHARED.session(fp) : bindings.get(fp);
  if (!b) return null;
  if (b.revoked) return null;
  if (b.notAfter < Math.floor(Date.now() / 1000)) return null;
  return b;
}

// ── abuse controls: capacity follows authority ─────────────────────────────
// Same lattice-keyed allowances as the reference. An anonymous caller gets the
// austere bucket because that is where abuse arrives.
const ALLOWANCES = {
  "A0xH0": { rate: 60, burst: 30, conc: 2, body: 64 * 1024 },
  "A0xH1": { rate: 300, burst: 150, conc: 4, body: 256 * 1024 },
  "A0xH2": { rate: 120, burst: 60, conc: 2, body: 64 * 1024 },
  "A1xH0": { rate: 600, burst: 300, conc: 8, body: 1024 * 1024 },
  "A1xH1": { rate: 3000, burst: 1000, conc: 16, body: 4 * 1024 * 1024 },
  "A1xH2": { rate: 6000, burst: 2000, conc: 32, body: 8 * 1024 * 1024 },
  "A2xH0": { rate: 3000, burst: 1000, conc: 16, body: 4 * 1024 * 1024 },
  "A2xH1": { rate: 6000, burst: 2000, conc: 32, body: 8 * 1024 * 1024 },
  "A2xH2": { rate: 30000, burst: 10000, conc: 64, body: 16 * 1024 * 1024 },
};
const ANONYMOUS = { rate: 20, burst: 10, conc: 1, body: 32 * 1024 };
const COST = { "tools/list": 1, "tools/call": 5, "_default": 5 };

const buckets = new Map();
const MAX_TRACKED = 50000;            // a limiter keyed on caller input must be bounded

function allowanceFor(tier) { return ALLOWANCES[tier] || ANONYMOUS; }

async function meter(key, tier, method, bodyBytes) {
  if (!RATE_LIMIT) return { allowed: true };
  const a = allowanceFor(tier);
  const cost = COST[method] ?? COST._default;
  if (bodyBytes > a.body) {
    return { allowed: false, limit: "body", retryAfter: 0,
             reason: `request body exceeds ${a.body} bytes for tier ${tier || "anonymous"}` };
  }
  if (SHARED) {
    // The key begins with the tier; Python hashes the two apart.
    const wait = await SHARED.rate(tier, key.slice(key.indexOf("|") + 1), a, cost);
    return !wait ? { allowed: true } : { allowed: false, limit: "rate", retryAfter: wait,
      reason: `rate limit for tier ${tier || "anonymous"} (${a.rate}/min)` };
  }
  const now = Date.now() / 1000;
  let b = buckets.get(key);
  if (!b) {
    if (buckets.size >= MAX_TRACKED) {
      // Evict oldest. Without this the limiter is itself a memory-exhaustion
      // vector, since the key comes from the caller.
      buckets.delete(buckets.keys().next().value);
    }
    b = { tokens: a.burst, updated: now };
    buckets.set(key, b);
  }
  b.tokens = Math.min(a.burst, b.tokens + (now - b.updated) * (a.rate / 60));
  b.updated = now;
  if (b.tokens < cost) {
    const retry = Math.max(1, Math.ceil((cost - b.tokens) / (a.rate / 60)));
    return { allowed: false, limit: "rate", retryAfter: retry,
             reason: `rate limit for tier ${tier || "anonymous"} (${a.rate}/min)` };
  }
  b.tokens -= cost;
  return { allowed: true };
}

// ── calls in flight ────────────────────────────────────────────────────────
// A rate limit does not stop slow calls piling up. Entries are deleted at zero,
// so this table is never larger than MAX_IN_FLIGHT.
const MAX_IN_FLIGHT = 256;
const inFlight = new Map();
let totalInFlight = 0;

async function takeSlot(key, tier) {
  if (!RATE_LIMIT) return () => {};
  const n = inFlight.get(key) || 0, most = allowanceFor(tier).conc;
  if (n >= most || totalInFlight >= MAX_IN_FLIGHT) return null;
  // Taken here before asking elsewhere, so nothing slips in while we wait.
  inFlight.set(key, n + 1);
  totalInFlight += 1;
  let held = true, giveBack = () => {};
  const release = () => {
    if (!held) return;
    held = false;
    totalInFlight -= 1;
    const left = inFlight.get(key) - 1;
    if (left > 0) inFlight.set(key, left); else inFlight.delete(key);
    giveBack();
  };
  if (!SHARED) return release;
  try {
    const lease = await SHARED.hold(tier, key, most);
    if (lease) { giveBack = lease; return release; }
  } catch (e) { release(); throw e; }
  release();
  return null;
}

// ── identity and mandate ───────────────────────────────────────────────────

async function parseIdentity(header, socket) {
  // XCP-Agent-Identity: <agentId>;<chainId>;<footprint>
  if (!header) return { ok: false, reason: "no identity header" };
  const parts = String(header).split(";");
  if (parts.length !== 3) return { ok: false, reason: "malformed identity header" };
  // Deliberately NOT trimmed. Normalising here lets this parser and an
  // upstream disagree about the same bytes, which is the differential the
  // binding digest exists to prevent.
  const [agentId, chainId, footprint] = parts;
  if (!/^\d+$/.test(agentId) || !/^\d+$/.test(chainId)) {
    return { ok: false, reason: "malformed identity header" };
  }
  // Anchored and case-fixed: an implementation that accepts "0X..." or a
  // footprint with surrounding whitespace will disagree with one that does
  // not, and both will believe they verified the same session.
  if (!/^0x[0-9a-f]{64}$/.test(footprint)) {
    return { ok: false, reason: "malformed certificate footprint" };
  }
  const off = TRUST.offWire(socket, footprint);
  if (off) return { ok: false, reason: off };
  const binding = await verify(footprint);
  if (!binding) return { ok: false, reason: "footprint is not bound to any session" };
  if (Number(agentId) !== binding.agentId) {
    return { ok: false, reason: "agent does not match the bound session" };
  }
  return { ok: true, agentId: Number(agentId), footprint, binding };
}

function scopeCovered(scopes, wanted) {
  return scopes.some((s) => {
    if (s === wanted) return true;
    if (s.endsWith("/*")) return wanted.startsWith(s.slice(0, -1));
    if (s.endsWith("*")) return wanted.startsWith(s.slice(0, -1));
    return false;
  });
}

function checkMandate(header, wantedScope, footprint) {
  if (!header) return { ok: false, reason: "no mandate presented" };
  let m;
  try { m = JSON.parse(header); }
  catch { return { ok: false, reason: "mandate is not valid JSON" }; }
  if (m === null || typeof m !== "object") {
    return { ok: false, reason: "mandate is not a JSON object" };
  }
  const notAfter = Number(m.notAfter || 0);
  if (!notAfter || notAfter < Math.floor(Date.now() / 1000)) {
    return { ok: false, reason: "mandate has expired" };
  }
  const scopes = (Array.isArray(m.mandateScope) ? m.mandateScope : [])
    .filter((s) => typeof s === "string");
  if (!scopeCovered(scopes, wantedScope)) {
    return { ok: false, reason: `mandate does not cover ${wantedScope}` };
  }
  // Above: what the mandate says. Here: who said it, and to whom.
  if (TRUST.signed) {
    const why = TRUST.mandate(m, footprint, wantedScope);
    if (why) return { ok: false, reason: why };
  }
  return { ok: true, mandate: m };
}

// ── protocol version negotiation ───────────────────────────────────────────

function negotiate(acceptHeader) {
  const accepts = String(acceptHeader || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (accepts.length === 0) {
    // A caller that says nothing gets the OLDEST version, not the newest.
    return { ok: true, version: PROTOCOL_VERSIONS[0] };
  }
  const common = accepts.filter((v) => PROTOCOL_VERSIONS.includes(v));
  if (common.length === 0) {
    return { ok: false, reason: `no common protocol version: caller accepts ` +
      `${JSON.stringify(accepts)}, this implementation supports ` +
      `${JSON.stringify(PROTOCOL_VERSIONS)}` };
  }
  common.sort();
  return { ok: true, version: common[common.length - 1] };
}

// ── helpers ────────────────────────────────────────────────────────────────

function send(res, status, obj, headers = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { "Content-Type": "application/json", ...headers });
  res.end(body);
}

function adminOk(req) {
  if (!ADMIN_TOKEN) return false;      // unset means DISABLED, not open
  const h = String(req.headers["authorization"] || "");
  const presented = h.toLowerCase().startsWith("bearer ") ? h.slice(7) : "";
  const a = Buffer.from(presented), b = Buffer.from(ADMIN_TOKEN);
  return a.length === b.length && timingSafeEqual(a, b);
}

class TooLarge extends Error {}

// What is over the cap is discarded, not kept, and the socket stays open long
// enough for the caller to be told why. REQUEST_TIMEOUT bounds how long it can send.
function readBody(req, cap) {
  return new Promise((resolve, reject) => {
    const refuse = () => reject(new TooLarge(`request body exceeds ${cap} bytes`));
    if (Number(req.headers["content-length"]) > cap) { req.resume(); return refuse(); }
    let size = 0, chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > cap) { chunks = []; refuse(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
    req.on("close", () => reject(new Error("the caller went away")));
  });
}

// A request body as a JSON object, or null. `null` and `[1]` are valid JSON and
// neither is a document this gateway takes.
function asObject(raw) {
  let v;
  try { v = JSON.parse(raw.toString() || "{}"); } catch { return null; }
  return v !== null && typeof v === "object" && !Array.isArray(v) ? v : null;
}

function clientKey(req, binding) {
  // With TLS the certificate was checked. The agent id is whatever the caller chose.
  if (binding) return `${binding.tier}|${TRUST.tls ? binding.footprint : binding.agentId}`;
  return `|${req.socket.remoteAddress || "anon"}`;
}

function audit(msg) {
  const t = new Date().toISOString().slice(11, 19);
  console.log(`[${t}] gw=${GATEWAY_ID} ${msg}`);
}

// ── routes ─────────────────────────────────────────────────────────────────

// Nothing a caller sends may end the process: an exception that escapes an async
// handler does exactly that in Node.
const options = { connectionsCheckingInterval: 5_000 };
const listener = (req, res) => {
  handle(req, res).catch((e) => {
    if (!(e instanceof TooLarge)) audit(`ERROR ${e.name}: ${e.message}`);
    if (res.headersSent) return res.destroy();
    if (e instanceof SharedStateDown) {
      return send(res, 503, { error: `XCP: ${e.message}; the call was not made` },
                  { "Retry-After": "2" });
    }
    if (e instanceof TooLarge) {
      return send(res, 413, { error: e.message }, { Connection: "close" });
    }
    return send(res, 500, { error: "internal error" });
  });
};
const server = TRUST.tls ? createTlsServer({ ...options, ...TRUST.tls }, listener)
                         : createServer(options, listener);

async function handle(req, res) {
  const path = req.url.split("?")[0];

  if (path === "/health" && req.method === "GET") {
    return send(res, 200, {
      ok: true, posture: POSTURE, gateway: GATEWAY_ID,
      implementation: "node",
      protocolVersions: PROTOCOL_VERSIONS, protocolCurrent: PROTOCOL_CURRENT,
      features: FEATURES,
      upstreams: Object.keys(UPSTREAMS),
      rateLimit: RATE_LIMIT
        ? { trackedCallers: buckets.size, maxTracked: MAX_TRACKED, failClosed: true }
        : "disabled",
    });
  }

  // Version negotiation runs before anything else. A caller this build cannot
  // talk to is refused with the list it does support, rather than being served
  // a response it may misread.
  const neg = negotiate(req.headers["xcp-accept-versions"]);
  if (!neg.ok) {
    return send(res, 400, { error: `XCP version negotiation failed: ${neg.reason}`,
                            supported: PROTOCOL_VERSIONS });
  }
  const vHeaders = { "XCP-Version": neg.version };

  if (path === "/v1/session/open" && req.method === "POST") {
    const m = await meter(clientKey(req, null), "", "tools/list", 0);
    if (!m.allowed) {
      return send(res, 429, { error: `XCP rate limit: ${m.reason}`, limit: m.limit },
                  { "Retry-After": String(Math.max(1, m.retryAfter)), ...vHeaders });
    }
    const body = asObject(await readBody(req, 64 * 1024));
    if (!body) return send(res, 400, { error: "invalid request body" }, vHeaders);
    if (!body.footprint || !body.agentId) {
      return send(res, 400, { error: "agentId and footprint are required" }, vHeaders);
    }
    const off = TRUST.offWire(req.socket, body.footprint);
    if (off) return send(res, 403, { error: off }, vHeaders);
    // A certificate your CA signed makes the agent registered (A1). It says nothing
    // of a company or a person, whatever the caller claims.
    if (TRUST.tls) body.tier = /^A[12]xH/.test(body.tier) ? "A1xH0" : "A0xH0";
    if (await isRevoked(String(body.footprint).toLowerCase())) {
      return send(res, 403, { error: "this session was revoked by a person and cannot be " +
                                     "reopened by the agent" }, vHeaders);
    }
    const b = await bind({
      agentId: Number(body.agentId), chainId: Number(body.chainId || 8453),
      footprint: String(body.footprint), tier: body.tier,
      mandateRoot: body.mandateRoot, rails: body.rails,
    });
    return send(res, 200, {
      sessionId: createHash("sha256").update(b.footprint).digest("hex").slice(0, 32),
      agentId: b.agentId, mandateRoot: b.mandateRoot, rails: b.rails,
      tier: b.tier, notAfter: b.notAfter,
    }, vHeaders);
  }

  if (path === "/v1/session/close" && req.method === "POST") {
    // The caller's own session, named by the header every client sends.
    const ident = await parseIdentity(req.headers["xcp-agent-identity"], req.socket);
    if (!ident.ok) return send(res, 401, { error: `XCP: ${ident.reason}` }, vHeaders);
    if (SHARED) await SHARED.close(ident.footprint); else bindings.delete(ident.footprint);
    return send(res, 200, { closed: true }, vHeaders);
  }

  if (path === "/admin/revoke" && req.method === "POST") {
    if (!adminOk(req)) {
      audit("admin/revoke refused (no valid admin token)");
      return send(res, 401, {
        error: "administrative endpoints require a bearer token; set " +
               "XCP_ADMIN_TOKEN on the gateway" }, vHeaders);
    }
    const body = asObject(await readBody(req, 64 * 1024)) || {};
    const fp = String(body.footprint || "").toLowerCase();
    // Known or not: it may have a session at another gateway, or be about to open one.
    const ok = /^0x[0-9a-f]{64}$/.test(fp);
    if (ok) await revoke(fp);
    return send(res, 200, { revoked: ok, permanent: ok && Boolean(SHARED) }, vHeaders);
  }

  if ((path === "/v1/a2t/call" || path === "/v1/a2a/delegate" ||
       path === "/v1/t2t/pipe") && req.method === "POST") {
    const stream = path.split("/")[2];

    // Identity first, so the caller's tier decides their allowance. But the
    // limiter runs whether or not they are verified: rejecting with 401 still
    // costs a lookup, so an unauthenticated flood must be metered too.
    const ident = await parseIdentity(req.headers["xcp-agent-identity"], req.socket);
    const tier = ident.ok ? ident.binding.tier : "";
    const key = clientKey(req, ident.ok ? ident.binding : null);
    const pre = await meter(key, tier, "tools/call", 0);
    if (!pre.allowed) {
      return send(res, 429, { error: `XCP rate limit: ${pre.reason}`, limit: pre.limit },
                  { "Retry-After": String(Math.max(1, pre.retryAfter)), ...vHeaders });
    }

    if (!ident.ok && POSTURE === "enforce") {
      audit(`${stream} REJECT (${ident.reason})`);
      return send(res, 401, { error: `XCP: unverified call. ${ident.reason}. ` +
                                     `Route through an XCP gateway.` }, vHeaders);
    }

    // Held from before the body is read until the upstream has answered, so a slow
    // upload and a slow tool both count.
    const release = await takeSlot(key, tier);
    if (!release) {
      return send(res, 429, { error: "XCP rate limit: too many calls in flight",
                              limit: "concurrency" },
                  { "Retry-After": "1", ...vHeaders });
    }
    try {
      return await governed(req, res, { stream, ident, tier, vHeaders });
    } finally { release(); }
  }

  return send(res, 404, { error: "no such endpoint" }, vHeaders);
}

async function governed(req, res, { stream, ident, tier, vHeaders }) {
    const body = asObject(await readBody(req, allowanceFor(tier).body));
    if (!body) return send(res, 400, { error: "invalid request body" }, vHeaders);

    const tool = String(body.tool || "");
    const scope = stream === "a2t" ? `mcp:tools/${tool}`
                : stream === "a2a" ? `a2a:delegate/${body.peerDid || ""}`
                : `t2t:chain/${body.src || ""}->${body.dst || ""}`;

    const footprint = ident.footprint || "";
    const purpose = String(req.headers["xcp-purpose"] || "").trim();
    const mand = checkMandate(req.headers["xcp-mandate"], scope, footprint);
    if (!mand.ok && POSTURE === "enforce") {
      await TRUST.standing?.conflict(footprint, purpose, scope, mand.reason);
      audit(`${stream} BLOCKED ${scope} (${mand.reason})`);
      return send(res, 403, { error: "XCP: action not covered by the mandate",
                              reason: mand.reason, scope }, vHeaders);
    }

    if (TRUST.standing) {
      const place = await TRUST.standing.admit({
        footprint, purpose, scope, onWire: ident.ok, signed: TRUST.signed && mand.ok,
        targets: stream === "a2t" ? [`tool:${body.server}.${tool}`]
               : stream === "a2a" ? [`agent:${body.peerDid || ""}`]
               : [`tool:${body.src || ""}`, `tool:${body.dst || ""}`],
      });
      if (place.refusal) {
        audit(`${stream} ${place.tier} STOPPED ${scope} (${place.refusal})`);
        return send(res, 403, { error: "XCP standing stopped this action",
                                tier: place.tier, reason: place.refusal }, vHeaders);
      }
    }

    const upstream = Object.hasOwn(UPSTREAMS, body.server) && UPSTREAMS[body.server];
    if (!upstream) {
      return send(res, 404, { error: `no upstream configured for ` +
                                     `${JSON.stringify(body.server || null)}` }, vHeaders);
    }
    try {
      const r = await fetch(upstream, {
        method: "POST",
        signal: AbortSignal.timeout(30_000),    // a hung tool must give its slot back
        headers: {
          "Content-Type": "application/json",
          "Mcp-Method": "tools/call", "Mcp-Name": tool,
          "XCP-Verified-By": GATEWAY_ID,
          "XCP-Agent-Identity": String(ident.agentId ?? ""),
          "XCP-Trust-Tier": tier,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
                               params: { name: tool, arguments: body.arguments || {} } }),
      });
      audit(`${stream} OK server=${body.server} tool=${tool}`);
      return send(res, 200, await r.json(), vHeaders);
    } catch (e) {
      return send(res, 502, { error: "upstream unavailable" }, vHeaders);
    }
}

limitConnections(server);
server.requestTimeout = 30_000;         // a whole request must arrive in this time
server.headersTimeout = 10_000;

server.listen(PORT, "127.0.0.1", () => {
  audit(`node gateway listening on 127.0.0.1:${PORT} posture=${POSTURE}`);
  for (const w of TRUST.warnings) audit(`WARNING: ${w}`);
  if (!ADMIN_TOKEN) audit("/admin/* is DISABLED: set XCP_ADMIN_TOKEN to enable it.");
});
