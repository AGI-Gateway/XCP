/**
 * An independent XCP gateway.
 *
 * Written against the conformance clauses, not by porting the Python. The
 * value of a second implementation is entirely in the places where it
 * disagrees — a specification with one implementation is a description of that
 * implementation.
 *
 * Implements: core, security. Federation/receipts are deliberately absent
 * rather than stubbed, because a stub that returns success is worse than an
 * honest 501.
 */
import { createServer } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { createHash, timingSafeEqual } from "node:crypto";
import { SharedStateDown, sharedFrom } from "../../core/gateway-ts/state.mjs";
import { limitConnections, trustFrom } from "../../core/gateway-ts/trust.mjs";

const PORT = Number(process.env.PORT || 8080);
const POSTURE = process.env.XCP_POSTURE || "enforce";
const RATE_LIMIT = process.env.XCP_RATE_LIMIT !== "0";
const ADMIN_TOKEN = process.env.XCP_ADMIN_TOKEN || "";
const PROTOCOL_VERSIONS = ["0.1", "0.2"];
// Throws, and so stops the start, if signers, certificates or tiers are misconfigured.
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

// ── trust lattice: capacity follows authority ──────────────────────────────
const ALLOWANCE = {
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
const ANON = { rate: 20, burst: 10, conc: 1, body: 32 * 1024 };
const COST = { "tools/list": 1, "tools/call": 5, _default: 5 };

// Bounded: a limiter keyed on an attacker-supplied value is itself a memory
// exhaustion vector if it grows without limit.
const MAX_TRACKED = 50_000;
const buckets = new Map();

function allowanceFor(tier) { return ALLOWANCE[tier] || ANON; }

async function meter(key, tier, method, bodyBytes) {
  if (!RATE_LIMIT) return null;
  const a = allowanceFor(tier);
  if (bodyBytes > a.body) return { limit: "body", retry: 0,
    reason: `request body exceeds ${a.body} bytes for tier ${tier || "anonymous"}` };
  if (SHARED) {
    const retry = await SHARED.rate(tier, key.slice(key.indexOf(":") + 1), a,
                                    COST[method] ?? COST._default);
    return !retry ? null : { limit: "rate", retry,
      reason: `rate limit for tier ${tier || "anonymous"} (${a.rate}/min)` };
  }
  const now = Date.now() / 1000;
  let b = buckets.get(key);
  if (!b) {
    if (buckets.size >= MAX_TRACKED) buckets.delete(buckets.keys().next().value);
    b = { tokens: a.burst, updated: now };
    buckets.set(key, b);
  }
  b.tokens = Math.min(a.burst, b.tokens + (now - b.updated) * (a.rate / 60));
  b.updated = now;
  const cost = COST[method] ?? COST._default;
  if (b.tokens < cost) {
    const retry = Math.max(1, Math.ceil((cost - b.tokens) / (a.rate / 60)));
    return { limit: "rate", retry,
             reason: `rate limit for tier ${tier || "anonymous"} (${a.rate}/min)` };
  }
  b.tokens -= cost;
  return null;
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

// ── sessions ───────────────────────────────────────────────────────────────
const sessions = new Map();   // footprint -> { agentId, tier, notAfter }

async function parseIdentity(h, socket) {
  const raw = h["xcp-agent-identity"];
  if (!raw) return { verified: false, reason: "no identity header" };
  const parts = String(raw).split(";");
  if (parts.length !== 3) return { verified: false, reason: "malformed identity header" };
  const [agentId, chainId, footprint] = parts;
  if (!/^\d+$/.test(agentId) || !/^0x[0-9a-fA-F]{64}$/.test(footprint))
    return { verified: false, reason: "malformed identity header" };
  const off = TRUST.offWire(socket, footprint);
  if (off) return { verified: false, reason: off };
  const fp = footprint.toLowerCase();
  if (await isRevoked(fp)) return { verified: false, reason: "session revoked" };
  const s = SHARED ? await SHARED.session(fp) : sessions.get(fp);
  if (!s) return { verified: false, reason: "footprint is not bound to any session" };
  if (s.notAfter < Date.now() / 1000)
    return { verified: false, reason: "session has expired" };
  return { verified: true, agentId: Number(agentId), tier: s.tier, footprint };
}

function checkMandate(h, scope, footprint) {
  const raw = h["xcp-mandate"];
  if (!raw) return "no mandate presented";
  let m;
  try { m = JSON.parse(raw); } catch { return "mandate is not valid JSON"; }
  if (m === null || typeof m !== "object") return "mandate is not a JSON object";
  if (!m.notAfter || Number(m.notAfter) < Date.now() / 1000)
    return "mandate has expired";
  const scopes = (Array.isArray(m.mandateScope) ? m.mandateScope : [])
    .filter((s) => typeof s === "string");
  if (!scopes.some((s) => s === scope || (s.endsWith("*") && scope.startsWith(s.slice(0, -1)))))
    return `scope ${scope} is not covered by the mandate`;
  return (TRUST.signed && TRUST.mandate(m, footprint, scope)) || null;
}

function adminOk(h) {
  if (!ADMIN_TOKEN) return false;
  const hdr = String(h.authorization || "");
  const got = hdr.toLowerCase().startsWith("bearer ") ? hdr.slice(7) : "";
  const a = Buffer.from(got), b = Buffer.from(ADMIN_TOKEN);
  return a.length === b.length && timingSafeEqual(a, b);
}

function negotiate(h) {
  const accept = String(h["xcp-accept-versions"] || "")
    .split(",").map((s) => s.trim()).filter(Boolean);
  if (!accept.length) return { ok: true, version: PROTOCOL_VERSIONS[0] };
  const common = accept.filter((v) => PROTOCOL_VERSIONS.includes(v));
  if (!common.length) return { ok: false };
  return { ok: true, version: common.sort().at(-1) };
}

// ── server ─────────────────────────────────────────────────────────────────
// A request body as a JSON object, or null. `null` and `[1]` are valid JSON and
// neither is a document this gateway takes.
function asObject(raw) {
  let v;
  try { v = JSON.parse(raw.toString() || "{}"); } catch { return null; }
  return v !== null && typeof v === "object" && !Array.isArray(v) ? v : null;
}

const json = (res, code, obj, extra = {}) => {
  res.writeHead(code, { "Content-Type": "application/json", ...extra });
  res.end(JSON.stringify(obj));
};

const options = { connectionsCheckingInterval: 5_000 };
const listener = (req, res) => {
  // Nothing a caller sends may end the process.
  serve(req, res).catch((e) => {
    if (res.headersSent) return res.destroy();
    if (e instanceof SharedStateDown)
      return json(res, 503, { error: `XCP: ${e.message}; the call was not made` },
                  { "Retry-After": "2" });
    console.error(`ERROR ${e.name}: ${e.message}`);
    json(res, 500, { error: "internal error" });
  });
};

// Nothing reads the body until the listeners below are attached, so the awaits before
// them lose none of it.
async function serve(req, res) {
  const h = req.headers;
  const url = req.url.split("?")[0];
  const ip = req.socket.remoteAddress || "anon";

  // The headers say who is calling, so the caller's own cap applies while the body
  // is arriving and not after all of it is in memory.
  const governed = url === "/v1/a2t/call" && req.method === "POST";
  const ident = governed ? await parseIdentity(h, req.socket) : { verified: false };
  const tier = ident.verified ? ident.tier : "";
  const key = ident.verified ? `agent:${TRUST.tls ? ident.footprint.toLowerCase() : ident.agentId}`
    : `anon:${ip}`;
  const cap = governed ? allowanceFor(tier).body : 64 * 1024;

  if (governed) {
    const release = await takeSlot(key, tier);
    if (!release) {
      req.resume();
      return json(res, 429, { error: "XCP rate limit: too many calls in flight",
                              limit: "concurrency" }, { "Retry-After": "1" });
    }
    res.on("close", release);           // answered, or the caller went away
    if (res.closed || req.destroyed) return release();
  }

  let chunks = [], size = 0, refused = false;
  const refuse = () => {
    if (refused) return;
    refused = true;
    chunks = [];
    json(res, 413, { error: `request body exceeds ${cap} bytes`, limit: "body" },
         { Connection: "close" });
  };
  if (Number(h["content-length"]) > cap) refuse();
  req.on("data", (c) => {
    size += c.length;
    if (size > cap) refuse();
    if (!refused) chunks.push(c);
  });
  req.on("error", () => {});
  await new Promise((done) => { req.on("end", done); req.on("close", done); });
  if (refused || !req.complete) return;
  return answer(Buffer.concat(chunks));

  async function answer(raw) {

    if (url === "/health") {
      return json(res, 200, {
        ok: true, posture: POSTURE, gateway: "xcp-node",
        protocolVersions: PROTOCOL_VERSIONS, protocolCurrent: "0.2",
        implementation: "node", rateLimit: RATE_LIMIT ? { active: true } : "disabled",
      });
    }

    const v = negotiate(h);
    if (!v.ok) return json(res, 400,
      { error: "XCP version negotiation failed", supported: PROTOCOL_VERSIONS });

    if (url === "/v1/session/open" && req.method === "POST") {
      const lim = await meter(`anon:${ip}`, "", "tools/list", raw.length);
      if (lim) return json(res, 429, { error: `XCP rate limit: ${lim.reason}` },
                           { "Retry-After": String(lim.retry) });
      const b = asObject(raw) || {};
      const fp = String(b.footprint || "").toLowerCase();
      if (!/^0x[0-9a-f]{64}$/.test(fp))
        return json(res, 400, { error: "a 32-byte footprint is required" });
      const off = TRUST.offWire(req.socket, fp);
      if (off) return json(res, 403, { error: off });
      // Your CA vouches that the agent is registered, and for nothing more.
      if (TRUST.tls) b.tier = /^A[12]xH/.test(b.tier) ? "A1xH0" : "A0xH0";
      if (await isRevoked(fp)) return json(res, 403,
        { error: "this session was revoked by a person and cannot be reopened by the agent" });
      const s = { agentId: Number(b.agentId || 0), tier: String(b.tier || "A0xH0"),
                  notAfter: Date.now() / 1000 + 7 * 86400 };
      if (SHARED) await SHARED.open(fp, s, 7 * 86400); else sessions.set(fp, s);
      return json(res, 200, { sessionId: createHash("sha256").update(fp).digest("hex").slice(0, 32),
                              tier: b.tier || "A0xH0" },
                  { "XCP-Version": v.version });
    }

    if (url === "/v1/a2t/call" && req.method === "POST") {
      // Metered BEFORE authentication: rejecting with 401 still costs a lookup,
      // so an unauthenticated flood is a denial of service unless it is priced.
      const lim = await meter(key, tier, "tools/call", raw.length);
      if (lim) return json(res, lim.limit === "body" ? 413 : 429,
        { error: `XCP rate limit: ${lim.reason}`, limit: lim.limit },
        lim.limit === "body" ? {} : { "Retry-After": String(lim.retry) });

      if (!ident.verified && POSTURE === "enforce")
        return json(res, 401, { error: `XCP: ${ident.reason}` });

      const b = asObject(raw) || {};
      const scope = `mcp:tools/${b.tool || ""}`;
      const footprint = (ident.footprint || "").toLowerCase();
      const purpose = String(h["xcp-purpose"] || "").trim();
      const why = checkMandate(h, scope, footprint);
      if (why && POSTURE === "enforce") {
        await TRUST.standing?.conflict(footprint, purpose, scope, why);
        return json(res, 403, { error: `XCP: ${why}`, scope });
      }
      const place = await TRUST.standing?.admit({
        footprint, purpose, scope, onWire: ident.verified, signed: TRUST.signed && !why,
        targets: [`tool:${b.server}.${b.tool}`] });
      if (place?.refusal)
        return json(res, 403, { error: "XCP standing stopped this action",
                                tier: place.tier, reason: place.refusal });

      return json(res, 502, { error: "no upstream configured in this implementation" },
                  { "XCP-Version": v.version });
    }

    if (url === "/admin/revoke" && req.method === "POST") {
      if (!adminOk(h)) return json(res, 401,
        { error: "administrative endpoints require a bearer token" });
      const b = asObject(raw) || {};
      const fp = String(b.footprint || "").toLowerCase();
      const ok = /^0x[0-9a-f]{64}$/.test(fp);
      if (ok) await revoke(fp);
      sessions.delete(fp);
      return json(res, 200, { revoked: ok, footprint: b.footprint, permanent: ok && Boolean(SHARED) });
    }

    json(res, 404, { error: "not found" });
  }
}
const server = TRUST.tls ? createTlsServer({ ...options, ...TRUST.tls }, listener)
                         : createServer(options, listener);
limitConnections(server);
server.requestTimeout = 30_000;         // a whole request must arrive in this time
server.headersTimeout = 10_000;
server.listen(PORT, "127.0.0.1", () => {
  console.log(`xcp-node listening on ${PORT} (posture=${POSTURE})`);
  for (const w of TRUST.warnings) console.log(`WARNING: ${w}`);
});
