/**
 * bridge.mjs — let an agent that starts its tools as local programs use an XCP gateway.
 *
 *     npx @agi-gateway/xcp mcp https://gateway.example --upstream github
 *
 * A gateway knows a caller by its certificate, and most MCP clients cannot show one. This
 * speaks MCP over stdin and stdout to the client, and over HTTPS with a certificate to the
 * gateway. It decides nothing: the gateway does, call by call, and its refusals come back
 * in words the model can read.
 *
 * It joins by itself, through the gateway's open door, and joins again each day. The key
 * and the certificate are in ~/.xcp/<gateway>, where `xcp join` keeps them too. So an agent
 * that proved who it is with `xcp join` is used as it is, and when that lapses this stops
 * and says so. It does not go on as a stranger without telling anyone.
 *
 * XCP_UPSTREAM_CREDENTIAL is your own key for the one tool server named by --upstream. It
 * goes to this gateway, which passes it on, and nowhere else.
 *
 * No dependencies.
 */
import { createPrivateKey, generateKeyPairSync, createPublicKey, sign, X509Certificate } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { Agent, request } from "node:https";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
const NAMED = { "tools/call": "name", "prompts/get": "name", "resources/read": "uri" };
const RENEW_MS = 10 * 60_000;         // before it lapses
const WAIT_MS = 330_000;              // the gateway gives a call 300 seconds
const MOST = 32 * 1024 * 1024;

/** Something only the person who set this up can put right. */
export class Told extends Error {}

// ── a certificate signing request ──

function der(tag, ...parts) {
  const body = Buffer.concat(parts), n = body.length;
  return Buffer.concat([Buffer.from([tag, ...(n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255])]), body]);
}
const ECDSA_SHA256 = Buffer.from("300a06082a8648ce3d040302", "hex");

/** PKCS #10 for a P-256 key, with no name in it: a gateway ignores names anyway. */
export function signingRequest(key) {
  const info = der(0x30, der(0x02, Buffer.from([0])), der(0x30),
    createPublicKey(key).export({ type: "spki", format: "der" }), der(0xa0));
  const whole = der(0x30, info, ECDSA_SHA256, der(0x03, Buffer.from([0]), sign("sha256", info, key)));
  return `-----BEGIN CERTIFICATE REQUEST-----\n${whole.toString("base64").match(/.{1,64}/g).join("\n")}\n`
    + "-----END CERTIFICATE REQUEST-----\n";
}

// ── what goes over the wire ──

const PLAIN = /^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/;
const headerValue = (text) => (PLAIN.test(text) && !/^=\?base64\?.*\?=$/.test(text) ? text
  : `=?base64?${Buffer.from(text).toString("base64")}?=`);

/** The headers that repeat what the message says, as its own revision of MCP asks. */
export function headersFor(message, negotiated = "") {
  const said = message.params?._meta?.[VERSION_KEY];
  if (typeof said !== "string") return negotiated ? { "MCP-Protocol-Version": negotiated } : {};
  const name = message.params?.[NAMED[message.method]];
  return { "MCP-Protocol-Version": headerValue(said), "Mcp-Method": headerValue(message.method),
    ...(typeof name === "string" ? { "Mcp-Name": headerValue(name) } : {}) };
}

/** A refusal the model will read. A tool call gets a result, since an error is often shown to nobody. */
export function refusal(message, text) {
  const head = { jsonrpc: "2.0", id: message.id };
  if (message.method !== "tools/call") return { ...head, error: { code: -32603, message: text } };
  const modern = typeof message.params?._meta?.[VERSION_KEY] === "string";
  return { ...head, result: { ...(modern ? { resultType: "complete" } : {}),
    content: [{ type: "text", text }], isError: true } };
}

const printable = (v, most = 300) => String(v ?? "").replace(/[^\x20-\x7e]/g, "?").slice(0, most);

export class Bridge {
  constructor({ gateway, upstream = "", credential = "", home = homedir(), log = () => {}, version = "0" }) {
    let url;
    try { url = new URL(/^[a-z]+:\/\//i.test(gateway) ? gateway : `https://${gateway}`); } catch { url = null; }
    if (!url || url.protocol !== "https:" || url.username || url.password) throw new Told("a gateway's address starts with https://");
    if (upstream && !/^[A-Za-z0-9._-]+$/.test(upstream)) throw new Told(`${printable(upstream)} is not the name of a tool server`);
    if (credential && !upstream) throw new Told("say which tool server XCP_UPSTREAM_CREDENTIAL is for, with --upstream");
    if (/[^\x21-\x7e ]/.test(credential)) throw new Told("XCP_UPSTREAM_CREDENTIAL has a character that a header cannot hold");
    this.origin = url.origin;
    this.path = upstream ? `/mcp/${upstream}` : "/mcp";
    this.extra = { "User-Agent": `xcp-bridge/${version}`, ...(credential
      ? { "XCP-Upstream-Credential": credential, "XCP-Upstream-Audience": upstream } : {}) };
    this.dir = join(home, ".xcp", url.host.replaceAll(":", "_"));
    this.log = log;
    this.negotiated = "";
    this.agent = null;
    this.until = 0;
    this.joining = null;
  }

  /** One request. `left` on an error says whether it may have reached the gateway. */
  ask(path, body, headers, agent) {
    return new Promise((done, fail) => {
      let left = false;
      const lost = (e) => fail(Object.assign(e, { left }));
      const req = request(this.origin + path, { method: body ? "POST" : "GET", agent, timeout: WAIT_MS, headers: {
        "Content-Type": "application/json", Accept: "application/json, text/event-stream",
        "Content-Length": Buffer.byteLength(body), ...headers } }, (res) => {
        const parts = [];
        let size = 0;
        res.on("data", (d) => { size += d.length; size > MOST ? res.destroy(new Error("the answer is too long")) : parts.push(d); });
        res.on("end", () => done({ status: res.statusCode, headers: res.headers, text: Buffer.concat(parts).toString("utf8") }));
        res.on("error", lost);
      });
      req.on("finish", () => { left = true; });
      req.on("timeout", () => req.destroy(new Error("the gateway did not answer in time")));
      req.on("error", lost);
      req.end(body);
    });
  }

  key() {
    const at = join(this.dir, "agent.key");
    try { return createPrivateKey(readFileSync(at)); } catch (e) { if (e.code !== "ENOENT") throw new Told(`${at} cannot be used: ${e.message}`); }
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    try {
      writeFileSync(at, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" });
    } catch (e) { if (e.code !== "EEXIST") throw new Told(`${at} cannot be written: ${e.message}`); }
    return createPrivateKey(readFileSync(at));      // another bridge may have been first
  }

  /** An https agent that shows a certificate which still runs, joining the gateway if need be. */
  async known() {
    if (this.agent && Date.now() < this.until - RENEW_MS) return this.agent;
    this.joining ??= this.join().finally(() => { this.joining = null; });
    return this.joining;
  }

  agentWith(key, pem) {
    return new Agent({ keepAlive: true, key: key.export({ type: "pkcs8", format: "pem" }), cert: pem });
  }

  /** Whether the gateway still takes this certificate. Asked with something harmless, not with a call. */
  async takes(agent) {
    try {
      await this.ask("/health", "", {}, agent);
      return true;
    } catch (e) {
      // It hangs up on a certificate from an authority it no longer has.
      if (e.code === "ECONNRESET" || /^ERR_SSL_/.test(e.code ?? "")) return false;
      throw e;
    }
  }

  async join() {
    const key = this.key(), at = join(this.dir, "agent.pem");
    let pem = "", cert = null;
    try { pem = readFileSync(at, "utf8"); cert = new X509Certificate(pem); } catch { /* none, or not one */ }
    const fits = cert && cert.checkPrivateKey(key), lapsed = !fits || Date.parse(cert.validTo) - Date.now() < RENEW_MS;
    // A name in it is one this agent proved. Only the person who holds the proof can renew that.
    const proven = fits && Boolean(cert.subjectAltName);
    if (lapsed || !await this.takes(this.agentWith(key, pem))) {
      if (proven) {
        throw new Told(`this agent's proven identity at ${this.origin} ${lapsed ? "has lapsed" : "is no longer accepted"}. `
          + `Prove it again with \`xcp join\`, or delete ${at} to go on as a stranger, in Hell.`);
      }
      const r = await this.ask("/v1/enrol", JSON.stringify({ csr: signingRequest(key) }), { "User-Agent": this.extra["User-Agent"] });
      let got = {};
      try { got = JSON.parse(r.text); } catch { /* said below */ }
      if (r.status !== 200 || typeof got.certificate !== "string") {
        throw new Told(`${this.origin} did not let this agent in (${r.status}): ${printable(got.error ?? "no reason given")}`);
      }
      pem = got.certificate;
      cert = new X509Certificate(pem);
      if (!cert.checkPrivateKey(key)) throw new Told(`${this.origin} answered with a certificate for another key`);
      writeFileSync(`${at}.${process.pid}`, pem, { mode: 0o600 });
      renameSync(`${at}.${process.pid}`, at);
      this.log(`joined ${this.origin} as ${printable(got.footprint, 66)}, in Hell, until ${cert.validTo}`);
      if (/^https:\/\/[^\s@]+$/.test(got.privacyNotice ?? "")) this.log(`what it keeps about you: ${printable(got.privacyNotice)}`);
    }
    // The old one is left alone: calls may still be using it.
    this.until = Date.parse(cert.validTo);
    this.agent = this.agentWith(key, pem);
    return this.agent;
  }

  /** The gateway's answer to one message, or null for a notification. */
  async answer(message) {
    if (!message || typeof message !== "object" || Array.isArray(message) || typeof message.method !== "string") {
      return { jsonrpc: "2.0", id: message?.id ?? null, error: { code: -32600, message: "expected one JSON-RPC 2.0 request" } };
    }
    if (message.id === undefined) return null;      // a gateway has no use for these
    const body = JSON.stringify(message);
    let r;
    try {
      const agent = await this.known();
      r = await this.ask(this.path, body, { ...headersFor(message, this.negotiated), ...this.extra }, agent);
    } catch (e) {
      if (e instanceof Told) return refusal(message, e.message);
      this.until = 0;                               // look at the certificate again before the next one
      return refusal(message, `${this.origin} could not be reached: ${printable(e.message)}.`
        + (e.left && message.method === "tools/call" ? " The call may have run. Check before you repeat it." : ""));
    }
    let d = null;
    try { d = JSON.parse(r.text); } catch { /* said below */ }
    if (d && d.jsonrpc === "2.0" && ("result" in d || "error" in d)) {
      if (message.method === "initialize" && typeof d.result?.protocolVersion === "string") this.negotiated = d.result.protocolVersion;
      return d;
    }
    const why = [d?.error, d?.reason].filter((x) => typeof x === "string").join(": ") || `it answered ${r.status}`;
    const wait = r.headers["retry-after"];
    return refusal(message, `${this.origin}: ${printable(why)}${wait ? `. Try again in ${printable(wait, 20)} seconds` : ""}`);
  }
}

/** Read messages from `input` a line at a time until it ends. Resolves when all are answered. */
export async function serve(bridge, input = process.stdin, output = process.stdout) {
  const open = new Set();
  for await (const line of createInterface({ input, crlfDelay: Infinity })) {
    if (!line.trim()) continue;
    let message;
    try { message = JSON.parse(line); } catch {
      output.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "that is not JSON" } })}\n`);
      continue;
    }
    const one = bridge.answer(message)
      .catch((e) => refusal(message, `the bridge failed: ${printable(e.message)}`))
      .then((a) => { if (a) output.write(`${JSON.stringify(a)}\n`); });
    open.add(one);
    one.finally(() => open.delete(one));
    // The version is agreed in the first exchange, and what follows has to carry it.
    if (message?.method === "initialize") await one;
  }
  await Promise.all(open);
  bridge.agent?.destroy();
}
