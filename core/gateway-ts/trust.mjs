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
 * Node has no keccak256 and cannot recover a signer. Both come from @noble/curves,
 * pinned to a release that was itself audited; README.md says which and why.
 */
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import tlsModule from "node:tls";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

// ── hashes and signers ─────────────────────────────────────────────────────
export const keccak256 = (data) => Buffer.from(keccak_256(new Uint8Array(Buffer.from(data))));
export const digest = (data) => "0x" + keccak256(data).toString("hex");
const word = (n) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");

/** The address that signed this 32-byte hash, or null. */
export function recover(hash, signature) {
  const hex = String(signature).replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{130}$/.test(hex)) return null;
  const sig = Buffer.from(hex, "hex");
  const v = sig[64] >= 27 ? sig[64] - 27 : sig[64];
  if (v > 1) return null;
  try {
    const pub = secp256k1.Signature
      .fromBytes(new Uint8Array([v, ...sig.subarray(0, 64)]), "recovered")
      .recoverPublicKey(new Uint8Array(hash)).toBytes(false);
    return "0x" + keccak256(pub.subarray(1)).subarray(12).toString("hex");
  } catch { return null; }                 // r or s out of range, or not on the curve
}

// ── hybrid signatures (protocol/signing.py) ────────────────────────────────
// secp256k1 and ML-DSA-65 over the same bytes, and both must hold. ML-DSA is Node's own,
// from 24.7. An older Node cannot check one, and does not start if it would have to.
const MARK = "+mldsa65:", PREFIX = "mldsa65:", CONTEXT = Buffer.from("XCP");
const SPKI = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
export const hasMlDsa = (() => {
  try { return !!crypto.generateKeyPairSync("ml-dsa-65"); } catch { return false; }
})();

/** Who signed these bytes, or null. A hybrid is one name for both of its keys. */
export function signerOf(signed, signature) {
  const s = String(signature);
  if (!s.startsWith(PREFIX)) return recover(keccak256(signed), s);
  const text = s.slice(PREFIX.length), whole = Buffer.from(text, "base64url");
  if (!hasMlDsa || whole.length !== 65 + 1952 + 3309 || whole.toString("base64url") !== text) {
    return null;
  }
  const pub = whole.subarray(65, 65 + 1952);
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([SPKI, pub]), format: "der",
                                         type: "spki" });
    if (!crypto.verify(null, signed, { key, context: CONTEXT }, whole.subarray(65 + 1952))) {
      return null;
    }
  } catch { return null; }
  const who = recover(keccak256(signed), whole.subarray(0, 65).toString("hex"));
  return who && who + MARK + digest(pub);
}

/** The signer of a plain-text message (EIP-191). */
export function recoverText(text, signature) {
  const body = Buffer.from(text);
  return signerOf(Buffer.concat([
    Buffer.from(`\x19Ethereum Signed Message:\n${body.length}`), body]), signature);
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
  const who = signerOf(Buffer.concat([Buffer.from([0x19, 1]), domain, message]), m.signature);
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
    out.set(id, { rec, calls: 0, digest: digest(JSON.stringify(sorted(body))) });
  }
  return out;
}

// ── standing ───────────────────────────────────────────────────────────────
const RANK = { hell: 0, hearth: 1, heaven: 2 };

class Standing {
  constructor(purposes, reach) {
    this.purposes = purposes;
    this.shared = null;                    // state.mjs, when several gateways count as one
    this.kills = new Map();                // footprint -> why. Until restart.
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

  /** What is known of this agent beyond the signed records. */
  async known(footprint) {
    if (this.shared) return this.shared.standing(footprint);
    return { killed: this.kills.get(footprint) || "", suspended: {}, downgraded: {}, calls: null };
  }

  /** Why this call does not serve the purpose it names, or "". */
  unfit(footprint, id, scope, known) {
    if (!id) return "no purpose stated";
    const e = this.purposes.get(id);
    if (!e || !e.rec.agents.includes(footprint)) return "purpose is not one this agent was given";
    if (e.rec.notAfter <= Date.now() / 1000) return "purpose has expired and needs a person to renew it";
    if (!e.rec.scopes.some((s) => covers(s, scope))) return `${scope} does not serve this purpose`;
    if (Object.hasOwn(known.suspended, id)) return `suspended by a person: ${known.suspended[id]}`;
    if (Object.hasOwn(known.downgraded, `${footprint}|${id}`)) return "downgraded by the judges";
    const calls = known.calls ? Number(known.calls.get(`${id}@${e.digest}`) || 0) : e.calls;
    if (calls >= e.rec.reviewAfterCalls) return "purpose is due for human review";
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
  async conflict(footprint, id, scope, why, known = null) {
    known ??= await this.known(footprint);
    if (!this.unfit(footprint, id, scope, known) || known.killed) return;
    if (this.shared) await this.shared.kill(footprint, why);
    else this.kills.set(footprint, why);
  }

  /** The person's word on work this call belongs to, whichever purpose it names. */
  stopped(footprint, id, scope, known) {
    for (const [pid, why] of Object.entries(known.suspended)) {
      const e = this.purposes.get(pid);
      if (e?.rec.agents.includes(footprint)
          && (pid === id || e.rec.scopes.some((s) => covers(s, scope)))) return why;
    }
    return "";
  }

  async admit({ footprint, purpose, scope, targets, signed, onWire }) {
    const known = await this.known(footprint);
    const unfit = this.unfit(footprint, purpose, scope, known);
    const why = !signed ? "the mandate is not signed by anyone this gateway trusts"
      : !onWire ? "the connection does not show the agent's certificate" : unfit;
    const tier = why ? "hell" : "hearth";
    const stop = (refusal) => ({ tier, refusal });
    const halted = this.stopped(footprint, purpose, scope, known);
    if (halted) return stop(`purpose suspended by a person: ${halted}`);
    if (tier === "hell" && known.killed) {
      return stop(`killed after a conflict: ${known.killed}`);
    }
    const cite = this.forbidden(footprint, purpose, scope);
    if (cite) {
      await this.conflict(footprint, purpose, scope, `${scope} is forbidden under ${cite}`, known);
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
    if (tier === "hearth") {
      const e = this.purposes.get(purpose);
      if (this.shared) await this.shared.spend(purpose, e.digest); else e.calls += 1;
    }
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

/** For tests: standing from signed records already read. */
export const standingFrom = (records, reach, signers) =>
  new Standing(loadPurposes(records, new Set(signers)), reach);

// ── from the environment ───────────────────────────────────────────────────
function addresses(env, name) {
  const out = new Set();
  for (const s of (env[name] || "").split(",").map((x) => x.trim().toLowerCase())) {
    if (!s) continue;
    // A typo must not silently trust nobody.
    if (!/^0x[0-9a-f]{40}(\+mldsa65:0x[0-9a-f]{64})?$/.test(s)) {
      throw new Error(`${name}: ${s} is not an address`);
    }
    const hybrid = s.includes(MARK);
    if (hybrid && !hasMlDsa) {
      throw new Error(`${name}: ${s} signs with ML-DSA, which needs Node 24.7 or later`);
    }
    if (!hybrid && pqRequired(env)) {
      throw new Error(`${name}: ${s} has no post-quantum key, and XCP_PQ=require`);
    }
    out.add(s);
  }
  if (new Set([...out].map((s) => s.split("+")[0])).size !== out.size) {
    throw new Error(`${name} lists one address twice`);
  }
  return out;
}

/** XCP_PQ=require: hybrid signatures, and hybrid key agreement for every connection. */
function pqRequired(env) {
  const v = (env.XCP_PQ || "prefer").trim().toLowerCase();
  if (v !== "prefer" && v !== "require") throw new Error("XCP_PQ must be prefer or require");
  return v === "require";
}
const HYBRID_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024";

/** Everything a Node gateway needs to decide who is asking. Throws if misconfigured. */
export function trustFrom(env = process.env) {
  const signers = addresses(env, "XCP_MANDATE_SIGNERS");
  const chainId = Number(env.CHAIN_ID || 8453);
  // Asked for and not done here is worse than not asked for.
  for (const name of ["XCP_REQUIRE_RETRY_KEY", "XCP_SEALED_CREDENTIALS_ONLY"]) {
    if (env[name] === "1") throw new Error(`${name} is not enforced by the Node gateway`);
  }
  if (pqRequired(env)) {
    try { tlsModule.createSecureContext({ ecdhCurve: HYBRID_GROUPS }); } catch {
      throw new Error("XCP_PQ=require needs a Node built with OpenSSL 3.5 or later");
    }
    // Node's own default, so it holds for the tool servers and Redis as well.
    tlsModule.DEFAULT_ECDH_CURVE = HYBRID_GROUPS;
    tlsModule.DEFAULT_MIN_VERSION = "TLSv1.3";
  }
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
