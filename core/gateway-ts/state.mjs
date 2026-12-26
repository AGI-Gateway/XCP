/**
 * One memory for several Node gateways: XCP_SHARED_STATE, as trust/shared.py is for
 * the Python ones. They use the same Redis, scripts and keys, so an agent has one
 * allowance across both kinds, and one revoked at either is refused by both.
 *
 * Sessions are kept apart. A Node gateway may be run without certificates, and what
 * it was told then must not open a session on a gateway that checks them.
 *
 * If Redis does not answer, every call that needs it is refused.
 */
import net from "node:net";
import tls from "node:tls";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { digest } from "./trust.mjs";

const PREFIX = "{xcp}:";
const LEASE = 300;                         // as in trust/shared.py

// The same text as trust/shared.py; tests/test_shared.py compares them.
const NOW = `
local now = tonumber(ARGV[1])
if not now then local t = redis.call('TIME'); now = tonumber(t[1]) + tonumber(t[2]) / 1e6 end
local sec = math.floor(now)
local P = '{xcp}:'
`;
export const RATE = NOW + `
local rate, burst, cost = tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4])
local b = redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens = tonumber(b[1]) or burst
tokens = math.min(burst, tokens + math.max(0, now - (tonumber(b[2]) or now)) * rate)
local ok = tokens >= cost
if ok then tokens = tokens - cost end
redis.call('HSET', KEYS[1], 'tokens', string.format('%.6f', tokens), 'at',
           string.format('%.6f', now))
redis.call('EXPIRE', KEYS[1], math.ceil(burst / rate) + 1)
if ok then return 0 end
return math.max(1, math.floor((cost - tokens) / rate) + 1)
`;
export const HOLD = NOW + `
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
redis.call('ZADD', KEYS[1], now + tonumber(ARGV[3]), ARGV[4])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]) + 1)
return 1
`;

export class SharedStateDown extends Error {}

/** Parse one reply at `i`: [value, next index], or null if it is not all here. */
function reply(buf, i) {
  const end = buf.indexOf("\r\n", i);
  if (end < 0) return null;
  const line = buf.toString("utf8", i + 1, end), next = end + 2;
  switch (buf[i]) {
    case 43: return [line, next];                                       // +
    case 45: return [new Error(line), next];                            // -
    case 58: return [Number(line), next];                               // :
    case 36: {                                                          // $
      const n = Number(line);
      if (n < 0) return [null, next];
      return buf.length < next + n + 2 ? null : [buf.toString("utf8", next, next + n), next + n + 2];
    }
    case 42: {                                                          // *
      const out = [];
      let at = next;
      for (let k = 0; k < Number(line); k++) {
        const r = reply(buf, at);
        if (!r) return null;
        out.push(r[0]);
        at = r[1];
      }
      return [Number(line) < 0 ? null : out, at];
    }
    default: throw new Error("not a Redis reply");
  }
}

/** Just enough of a Redis client: one connection, replies in order. */
class Redis {
  constructor(address) {
    const u = new URL(address);
    if (!["redis:", "rediss:"].includes(u.protocol)) {
      throw new Error("XCP_SHARED_STATE must be redis:// or rediss://");
    }
    if (u.searchParams.has("ssl_cert_reqs")) {
      throw new Error("XCP_SHARED_STATE must not change ssl_cert_reqs");
    }
    const ca = u.searchParams.get("ssl_ca_certs");
    this.options = { host: u.hostname.replace(/^\[|\]$/g, ""), port: Number(u.port || 6379),
                     ...(ca ? { ca: readFileSync(ca) } : {}) };
    this.options.servername = net.isIP(this.options.host) ? "" : this.options.host;
    this.secure = u.protocol === "rediss:";
    const [user, password] = [u.username, u.password].map(decodeURIComponent);
    this.hello = password ? [["AUTH", ...(user ? [user] : []), password]] : [];
    if (u.pathname.length > 1) this.hello.push(["SELECT", u.pathname.slice(1)]);
    this.waiting = [];
    this.downUntil = 0;
  }

  #open() {
    const s = this.secure ? tls.connect(this.options) : net.connect(this.options);
    let buf = Buffer.alloc(0);
    s.setNoDelay(true);
    s.unref();                             // must not keep a stopped gateway alive
    s.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      try {
        let i = 0;
        for (let r; i < buf.length && (r = reply(buf, i)); i = r[1]) this.waiting.shift()?.(r[0]);
        buf = buf.subarray(i);
      } catch (e) { this.#drop(s, e.message); }
    });
    s.on("error", (e) => this.#drop(s, e.code || e.message));
    s.on("close", () => this.#drop(s, "connection closed"));
    this.socket = s;
    for (const c of this.hello) {
      this.#send(c, (r) => { if (r instanceof Error) this.#drop(s, "sign-in refused"); });
    }
  }

  #send(args, done) {
    this.waiting.push(done);
    this.socket.write(Buffer.concat([Buffer.from(`*${args.length}\r\n`),
      ...args.flatMap((a) => {
        const b = Buffer.from(String(a));
        return [Buffer.from(`$${b.length}\r\n`), b, Buffer.from("\r\n")];
      })]));
  }

  // Nothing is sent again: a script whose answer was lost may have run.
  #drop(s, why) {
    if (this.socket !== s) return;
    this.socket = null;
    this.downUntil = Date.now() + 1000;
    const lost = this.waiting;
    this.waiting = [];
    s.destroy();
    for (const f of lost) f(new SharedStateDown(`shared state is unavailable (${why})`));
  }

  call(...args) {
    return new Promise((resolve, reject) => {
      if (!this.socket) {
        // Say no at once for a second instead of making each caller wait.
        if (Date.now() < this.downUntil) {
          return reject(new SharedStateDown("shared state is unavailable"));
        }
        this.#open();
      }
      const s = this.socket;
      const timer = setTimeout(() => this.#drop(s, "timed out"), 2000);
      this.#send(args, (r) => {
        clearTimeout(timer);
        if (!(r instanceof Error)) return resolve(r);
        reject(r instanceof SharedStateDown ? r
          : new SharedStateDown(`shared state refused a command (${r.message.split(" ")[0]})`));
      });
    });
  }
}

const caller = (tier, key) => digest(JSON.stringify([tier, key])).slice(2);
const pairs = (list) => {
  const m = new Map();
  for (let i = 0; i < list.length; i += 2) m.set(list[i], list[i + 1]);
  return m;
};

class Shared {
  constructor(address) { this.redis = new Redis(address); }

  async check() {
    const info = await this.redis.call("INFO", "memory");
    const policy = /maxmemory_policy:(\S+)/.exec(info)?.[1];
    if (policy && policy !== "noeviction") {
      throw new Error(`Redis has maxmemory-policy ${policy}, so it may forget revocations ` +
                      "when full. Set it to noeviction");
    }
  }

  /** Seconds to wait, or 0 if the call may go ahead. */
  rate(tier, key, { rate, burst }, cost) {
    return this.redis.call("EVAL", RATE, 1, `${PREFIX}rate:${caller(tier, key)}`, "",
                           rate / 60, burst, cost);
  }

  /** A function that gives the slot back, or null if none is free. */
  async hold(tier, key, most) {
    const at = `${PREFIX}held:${caller(tier, key)}`, id = randomBytes(12).toString("hex");
    if (!await this.redis.call("EVAL", HOLD, 1, at, "", most, LEASE, id)) return null;
    // If this is lost, the lease runs out by itself.
    return () => { this.redis.call("ZREM", at, id).catch(() => {}); };
  }

  async revoked(footprint) {
    return await this.redis.call("HEXISTS", `${PREFIX}revoked`, footprint) === 1;
  }
  revoke(footprint) {
    return this.redis.call("HSETNX", `${PREFIX}revoked`, footprint, Math.floor(Date.now() / 1000));
  }

  async session(footprint) {
    const t = await this.redis.call("GET", `${PREFIX}node-session:${footprint}`);
    return t ? JSON.parse(t) : null;
  }
  open(footprint, session, seconds) {
    return this.redis.call("SET", `${PREFIX}node-session:${footprint}`, JSON.stringify(session),
                           "EX", seconds);
  }
  close(footprint) { return this.redis.call("DEL", `${PREFIX}node-session:${footprint}`); }

  /** What every gateway has decided about this agent, Python's judges included. */
  async standing(footprint) {
    const [doc, calls, killed] = await Promise.all([
      this.redis.call("GET", `${PREFIX}standing`),
      this.redis.call("HGETALL", `${PREFIX}purpose-calls`),
      this.redis.call("HGET", `${PREFIX}node-killed`, footprint)]);
    const s = doc ? JSON.parse(doc) : {};
    return { killed: s.killed?.[footprint] || killed || "", suspended: s.suspended || {},
             downgraded: s.downgraded || {}, calls: pairs(calls) };
  }
  kill(footprint, why) { return this.redis.call("HSETNX", `${PREFIX}node-killed`, footprint, why); }
  spend(id, purposeDigest) {
    return this.redis.call("HINCRBY", `${PREFIX}purpose-calls`, `${id}@${purposeDigest}`, 1);
  }
}

/** The shared store, checked, or null when gateways count alone. */
export async function sharedFrom(env = process.env) {
  if (!env.XCP_SHARED_STATE) return null;
  const s = new Shared(env.XCP_SHARED_STATE);
  await s.check();
  return s;
}
