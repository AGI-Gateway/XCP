/**
 * Who signed this, and may this agent act on it. Shared by both Node gateways.
 *
 * The rules are the Python gateway's (protocol/mandate.py, trust/purpose.py,
 * trust/standing.py) and tests/test_node_trust.py runs the two side by side.
 *
 *     Hell     no purpose, or no proof of one
 *     Hearth   a mandate signed by someone in XCP_MANDATE_SIGNERS, on a connection
 *              whose certificate is the agent's, serving a purpose signed by
 *              someone in XCP_PURPOSE_SIGNERS
 *     Heaven   never here. It takes every judge's vote and an OAuth token bound to
 *              the certificate, which only the Python gateway checks, so a target
 *              placed in Heaven is refused.
 *
 * Node has no keccak256 and cannot recover a signer, so both are below. They only
 * check public values: nothing here ever holds a private key, so the arithmetic
 * does not need to hide its timing. Do not sign with it.
 */
import { readFileSync } from "node:fs";

// ── keccak256 (the original padding, which is not SHA3-256's) ──────────────
const M64 = (1n << 64n) - 1n;
const ROUND = [], ROT = [];
{
  let r = 1n;                              // the LFSR that defines the constants
  for (let i = 0; i < 24; i++) {
    let c = 0n;
    for (let j = 0; j < 7; j++) {
      if (r & 1n) c |= 1n << ((1n << BigInt(j)) - 1n);
      r = (r << 1n) ^ ((r >> 7n) * 0x171n);
    }
    ROUND.push(c);
  }
  let x = 1, y = 0;
  for (let t = 0; t < 24; t++) {
    ROT[x + 5 * y] = BigInt(((t + 1) * (t + 2) / 2) % 64);
    [x, y] = [y, (2 * x + 3 * y) % 5];
  }
  ROT[0] = 0n;
}
const rotl = (v, n) => n ? ((v << n) | (v >> (64n - n))) & M64 : v;

export function keccak256(data) {
  const input = Buffer.from(data), rate = 136;
  const padded = Buffer.alloc((Math.floor(input.length / rate) + 1) * rate);
  input.copy(padded);
  padded[input.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  let s = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) s[i] ^= padded.readBigUInt64LE(off + 8 * i);
    for (let round = 0; round < 24; round++) {
      const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
      const b = new Array(25);
      for (let x = 0; x < 5; x++) {
        const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1n);
        for (let y = 0; y < 5; y++) {
          b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[x + 5 * y] ^ d, ROT[x + 5 * y]);
        }
      }
      for (let y = 0; y < 25; y += 5) {
        for (let x = 0; x < 5; x++) {
          s[y + x] = b[y + x] ^ ((b[y + (x + 1) % 5] ^ M64) & b[y + (x + 2) % 5]);
        }
      }
      s[0] ^= ROUND[round];
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(s[i], 8 * i);
  return out;
}

export const digest = (data) => "0x" + keccak256(data).toString("hex");

// ── recovering a signer (secp256k1) ────────────────────────────────────────
const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
           0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n, 1n];
const mod = (a, m = P) => { const r = a % m; return r < 0n ? r + m : r; };

function pow(b, e, m) {
  let r = 1n;
  for (b = mod(b, m); e; e >>= 1n) { if (e & 1n) r = r * b % m; b = b * b % m; }
  return r;
}
const inverse = (a, m) => pow(a, m - 2n, m);

// Jacobian coordinates; z = 0 is the point at infinity.
function double([x, y, z]) {
  if (!y || !z) return [0n, 1n, 0n];
  const yy = y * y % P, s = 4n * x * yy % P, m = 3n * x * x % P;
  const nx = mod(m * m - 2n * s);
  return [nx, mod(m * (s - nx) - 8n * yy * yy), 2n * y * z % P];
}
function add(p, q) {
  if (!p[2]) return q;
  if (!q[2]) return p;
  const zp = p[2] * p[2] % P, zq = q[2] * q[2] % P;
  const u1 = p[0] * zq % P, u2 = q[0] * zp % P;
  const s1 = p[1] * zq % P * q[2] % P, s2 = q[1] * zp % P * p[2] % P;
  if (u1 === u2) return s1 === s2 ? double(p) : [0n, 1n, 0n];
  const h = mod(u2 - u1), r = mod(s2 - s1), hh = h * h % P, hhh = h * hh % P;
  const v = u1 * hh % P, x = mod(r * r - hhh - 2n * v);
  return [x, mod(r * (v - x) - s1 * hhh), h * p[2] % P * q[2] % P];
}

const num = (b) => BigInt("0x" + b.toString("hex"));
const word = (n) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");

/** The address that signed this 32-byte hash, or null. */
export function recover(hash, signature) {
  const hex = String(signature).replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{130}$/.test(hex)) return null;
  const sig = Buffer.from(hex, "hex");
  const r = num(sig.subarray(0, 32)), s = num(sig.subarray(32, 64));
  const v = sig[64] >= 27 ? sig[64] - 27 : sig[64];
  if (v > 1 || !r || !s || r >= N || s >= N) return null;
  const yy = (r * r % P * r + 7n) % P;
  let y = pow(yy, (P + 1n) / 4n, P);
  if (y * y % P !== yy) return null;       // r is not on the curve
  if (Number(y & 1n) !== v) y = P - y;
  const inv = inverse(r, N);
  const a = mod(-num(hash) * inv, N), b = s * inv % N, R = [r, y, 1n], GR = add(G, R);
  let q = [0n, 1n, 0n];
  for (let i = 255n; i >= 0n; i--) {
    q = double(q);
    const pick = ((a >> i) & 1n ? 1 : 0) + ((b >> i) & 1n ? 2 : 0);
    if (pick) q = add(q, pick === 1 ? G : pick === 2 ? R : GR);
  }
  if (!q[2]) return null;
  const zi = inverse(q[2], P), z2 = zi * zi % P;
  const pub = Buffer.concat([word(q[0] * z2 % P), word(q[1] * z2 % P * zi % P)]);
  return "0x" + keccak256(pub).subarray(12).toString("hex");
}

/** The signer of a plain-text message (EIP-191). */
export function recoverText(text, signature) {
  const body = Buffer.from(text);
  return recover(keccak256(Buffer.concat([
    Buffer.from(`\x19Ethereum Signed Message:\n${body.length}`), body])), signature);
}

// ── mandates (EIP-712) ─────────────────────────────────────────────────────
const MAX_LIFETIME = 90 * 86400;
const FOOTPRINT = /^0x[0-9a-f]{64}$/;
const text = (v) => typeof v === "string" && v !== "" && v.isWellFormed();
const hashText = (s) => keccak256(Buffer.from(s, "utf8"));
const DOMAIN_TYPE = hashText("EIP712Domain(string name,string version,uint256 chainId)");
const MANDATE_TYPE = hashText(
  "Mandate(string mandateId,string delegator,string agent,string scope,uint64 notAfter)");

// The scope list is signed as the text Python's json.dumps gives it: a space after
// each comma, and everything outside printable ASCII escaped.
function pythonList(list) {
  return "[" + list.map((s) => JSON.stringify(s).replace(/[^ -~]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"))).join(", ") + "]";
}

export const covers = (granted, wanted) => granted.endsWith("*")
  ? wanted.startsWith(granted.slice(0, -1)) : granted === wanted;

/** Why this mandate does not permit this agent this scope, or "". */
export function mandateRefusal(m, { footprint, scope, signers, chainId, now }) {
  if (m === null || typeof m !== "object" || Array.isArray(m)) return "mandate is not an object";
  if (!text(m.mandateId) || !text(m.delegator)) return "mandate needs a mandateId and a delegator";
  if (typeof m.agent !== "string" || !FOOTPRINT.test(m.agent)) {
    return "mandate does not name the agent it was given to";
  }
  const scopes = m.mandateScope;
  if (!Array.isArray(scopes) || !scopes.length || scopes.length > 256 || !scopes.every(text)) {
    return "mandateScope must be a non-empty list of scopes";
  }
  if (!Number.isSafeInteger(m.notAfter)) return "mandate notAfter must be an integer";
  const n = now ?? Math.floor(Date.now() / 1000);
  if (m.notAfter <= n) return "mandate expired";
  if (m.notAfter > n + MAX_LIFETIME) return "mandate lasts longer than 90 days";
  if (m.agent !== footprint.toLowerCase()) return "mandate was given to another agent";
  if (!scope || !scopes.some((g) => covers(g, scope))) return `scope ${scope} not granted`;
  if (typeof m.signature !== "string" || !m.signature) return "mandate is not signed";
  const domain = keccak256(Buffer.concat([
    DOMAIN_TYPE, hashText("ERC8004x"), hashText("2"), word(BigInt(chainId))]));
  const message = keccak256(Buffer.concat([
    MANDATE_TYPE, hashText(m.mandateId), hashText(m.delegator), hashText(m.agent),
    hashText(pythonList(scopes)), word(BigInt(m.notAfter))]));
  const who = recover(keccak256(Buffer.concat([Buffer.from([0x19, 1]), domain, message])),
                      m.signature);
  if (!who) return "mandate signature is invalid";
  if (who !== m.delegator.toLowerCase()) return "mandate was not signed by its delegator";
  // A mandate root is not accepted: here it would be one the agent chose.
  return signers.has(who) ? "" : "mandate was signed by someone this node does not trust";
}

// ── purposes ───────────────────────────────────────────────────────────────
const sorted = (v) => Array.isArray(v) ? v.map(sorted)
  : v !== null && typeof v === "object"
    ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v;
const PURPOSE_FIELDS = ["agents", "background", "beneficiaries", "id", "metrics", "notAfter",
                        "reviewAfterCalls", "scopes", "signature", "statement"].join();
const texts = (v) => Array.isArray(v) && v.length > 0 && v.every(text);

function loadPurposes(records, signers) {
  if (!Array.isArray(records) || !records.length) throw new Error("the register is empty");
  const out = new Map();
  for (const rec of records) {
    const id = rec?.id;
    const now = Math.floor(Date.now() / 1000);
    if (rec === null || typeof rec !== "object" || Object.keys(rec).sort().join() !== PURPOSE_FIELDS
        || !text(id) || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id) || out.has(id)
        || !texts(rec.scopes) || rec.scopes.some((s) => s.trim() === "*")
        || !texts(rec.agents) || !rec.agents.every((a) => FOOTPRINT.test(a))
        || !Number.isSafeInteger(rec.notAfter) || rec.notAfter > now + MAX_LIFETIME
        || !Number.isSafeInteger(rec.reviewAfterCalls) || rec.reviewAfterCalls < 1
        || !Array.isArray(rec.background?.laws) || !rec.background.laws.length
        || !rec.background.laws.every((l) => text(l?.cite) && Array.isArray(l.forbids)
                                             && l.forbids.every(text))) {
      throw new Error(`purpose ${JSON.stringify(id)} is malformed or repeated`);
    }
    const { signature, ...body } = rec;
    const who = recoverText("XCP-Purpose-v1:" + digest(JSON.stringify(sorted(body))), signature);
    if (!who || !signers.has(who)) throw new Error(`${id}: not signed by a trusted signer`);
    out.set(id, { rec, calls: 0 });
  }
  return out;
}

// ── standing ───────────────────────────────────────────────────────────────
const RANK = { hell: 0, hearth: 1, heaven: 2 };

class Standing {
  constructor(purposes, reach) {
    this.purposes = purposes;
    this.killed = new Map();               // footprint -> why. Until restart.
    if (reach === null || typeof reach !== "object" || Array.isArray(reach)) {
      throw new Error("XCP_REACH must map targets to tiers");
    }
    this.reach = Object.entries(reach);
    for (const [name, tier] of this.reach) {
      if (!/^(tool|agent):[^*]*\*?$/.test(name) || !Object.hasOwn(RANK, tier)) {
        throw new Error(`XCP_REACH: ${name}: ${tier} is not a target and a tier`);
      }
    }
  }

  tierOf(target) {
    let best = -1, found = "hearth";       // nobody placed it
    for (const [name, tier] of this.reach) {
      const wild = name.endsWith("*"), stem = wild ? name.slice(0, -1) : name;
      const weight = 2 * stem.length + (wild ? 0 : 1);
      if ((wild ? target.startsWith(stem) : target === stem) && weight > best) {
        [best, found] = [weight, tier];
      }
    }
    return found;
  }

  /** Why this call does not serve the purpose it names, or "". */
  unfit(footprint, id, scope) {
    if (!id) return "no purpose stated";
    const e = this.purposes.get(id);
    if (!e || !e.rec.agents.includes(footprint)) return "purpose is not one this agent was given";
    if (e.rec.notAfter <= Date.now() / 1000) return "purpose has expired and needs a person to renew it";
    if (!e.rec.scopes.some((s) => covers(s, scope))) return `${scope} does not serve this purpose`;
    if (e.calls >= e.rec.reviewAfterCalls) return "purpose is due for human review";
    return "";
  }

  /** The law that forbids this call, whichever of the agent's purposes it names. */
  forbidden(footprint, id, scope) {
    const mine = [...this.purposes.values()].filter((e) => e.rec.agents.includes(footprint));
    const named = this.purposes.get(id);
    const bind = mine.includes(named) && named.rec.scopes.some((s) => covers(s, scope))
      ? [named] : mine;
    for (const e of bind) {
      for (const law of e.rec.background.laws) {
        if (law.forbids.some((f) => covers(f, scope))) return law.cite;
      }
    }
    return "";
  }

  /** A check refused this call. In Hell that ends the agent's Hell traffic. */
  conflict(footprint, id, scope, why) {
    if (this.unfit(footprint, id, scope) && !this.killed.has(footprint)) {
      this.killed.set(footprint, why);
    }
  }

  admit({ footprint, purpose, scope, targets, signed, onWire }) {
    const unfit = this.unfit(footprint, purpose, scope);
    const why = !signed ? "the mandate is not signed by anyone this gateway trusts"
      : !onWire ? "the connection does not show the agent's certificate" : unfit;
    const tier = why ? "hell" : "hearth";
    const stop = (refusal) => ({ tier, refusal });
    if (tier === "hell" && this.killed.has(footprint)) {
      return stop(`killed after a conflict: ${this.killed.get(footprint)}`);
    }
    const cite = this.forbidden(footprint, purpose, scope);
    if (cite) {
      this.conflict(footprint, purpose, scope, `${scope} is forbidden under ${cite}`);
      return stop(`${scope} is forbidden under ${cite}`);
    }
    const at = targets.map((t) => [t, this.tierOf(t)]);
    for (const [t, stands] of at) {
      if (stands === "heaven") {
        return stop(`${t} stands in heaven, which this gateway cannot grant; use the Python gateway`);
      }
      if (RANK[stands] > RANK[tier]) {
        return stop(`${t} stands in ${stands}, above the reach of ${tier}` + (why ? ` (${why})` : ""));
      }
    }
    for (let i = 1; i < at.length; i++) {
      if (RANK[at[i][1]] > RANK[at[i - 1][1]]) {
        return stop(`${at[i - 1][0]} stands in ${at[i - 1][1]} and may not serve ${at[i][0]}`);
      }
    }
    if (tier === "hearth") this.purposes.get(purpose).calls += 1;
    return { tier, refusal: "" };
  }
}

// ── open connections ───────────────────────────────────────────────────────
// Counted from the moment they arrive, before any TLS handshake. An address is an
// IPv4 address or an IPv6 /64, which is what one customer is given.
export function limitConnections(server, env = process.env) {
  const setting = (name, fallback, least) => {
    const n = Number(env[name] || fallback);
    if (!Number.isInteger(n) || n < least) throw new Error(`${name} must be at least ${least}`);
    return n;
  };
  const each = setting("XCP_MAX_CONNECTIONS_PER_ADDRESS", 256, 0);     // 0 is off
  const most = setting("XCP_MAX_CONNECTIONS", 1000, 1);
  const open = new Map();
  let total = 0;
  server.on("connection", (socket) => {
    const address = addressOf(socket.remoteAddress);
    const held = open.get(address) || 0;
    if (total >= most || (address && each && held >= each)) return socket.destroy();
    total += 1;
    open.set(address, held + 1);
    socket.once("close", () => {
      total -= 1;
      const left = open.get(address) - 1;
      if (left) open.set(address, left); else open.delete(address);
    });
  });
}

export function addressOf(ip) {
  const s = String(ip || "").split("%")[0].toLowerCase();
  const v4 = /^(?:::ffff:)?(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) return v4[1];
  if (!s.includes(":")) return "";
  const [head, tail] = s.split("::");
  const left = head ? head.split(":") : [], right = tail ? tail.split(":") : [];
  const all = tail === undefined ? left
    : [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
  return all.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(":") + "::/64";
}

// ── from the environment ───────────────────────────────────────────────────
function addresses(env, name) {
  const out = new Set();
  for (const s of (env[name] || "").split(",").map((x) => x.trim().toLowerCase())) {
    if (!s) continue;
    // A typo must not silently trust nobody.
    if (!/^0x[0-9a-f]{40}$/.test(s)) throw new Error(`${name}: ${s} is not an address`);
    out.add(s);
  }
  return out;
}

/** Everything a Node gateway needs to decide who is asking. Throws if misconfigured. */
export function trustFrom(env = process.env) {
  const signers = addresses(env, "XCP_MANDATE_SIGNERS");
  const chainId = Number(env.CHAIN_ID || 8453);
  let standing = null, tls = null;
  if (env.XCP_TLS_CERT) {
    if (!env.XCP_TLS_KEY || !env.XCP_CLIENT_CA_BUNDLE) {
      throw new Error("XCP_TLS_CERT needs XCP_TLS_KEY and XCP_CLIENT_CA_BUNDLE");
    }
    tls = { cert: readFileSync(env.XCP_TLS_CERT), key: readFileSync(env.XCP_TLS_KEY),
            ca: readFileSync(env.XCP_CLIENT_CA_BUNDLE), minVersion: "TLSv1.3",
            // Asked for, and judged per request, so health checks need none.
            requestCert: true, rejectUnauthorized: false, handshakeTimeout: 10_000 };
  }
  if (env.XCP_PURPOSES) {
    const who = addresses(env, "XCP_PURPOSE_SIGNERS");
    if (!who.size || !signers.size || !tls) {
      throw new Error("XCP_PURPOSES needs XCP_PURPOSE_SIGNERS, XCP_MANDATE_SIGNERS and " +
                      "XCP_TLS_CERT; without them no agent could be told from another");
    }
    standing = new Standing(
      loadPurposes(JSON.parse(readFileSync(env.XCP_PURPOSES, "utf8")), who),
      env.XCP_REACH ? JSON.parse(readFileSync(env.XCP_REACH, "utf8")) : {});
  }
  return {
    signers, standing, tls, signed: signers.size > 0,
    warnings: [
      ...(signers.size ? [] : ["XCP_MANDATE_SIGNERS is not set, so agents can write their own " +
                               "mandates. Development only."]),
      ...(signers.size && !tls ? ["XCP_TLS_CERT is not set, so an agent is whoever it says it " +
                                  "is and a copied mandate works"] : []),
    ],

    /** Why the claimed footprint is not this connection's certificate, or "". */
    offWire(socket, footprint) {
      if (!tls) return "";
      const der = socket.authorized ? socket.getPeerCertificate(true)?.raw : null;
      if (!der) return "no trusted client certificate on this connection";
      return digest(der) === String(footprint).toLowerCase() ? ""
        : "footprint is not the certificate on this connection";
    },

    mandate(m, footprint, scope) {
      return mandateRefusal(m, { footprint, scope, signers, chainId });
    },
  };
}
