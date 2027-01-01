/**
 * bin.test.mjs — what `npx @agi-gateway/xcp gateway` asks Docker to do.
 *
 *     node sdk/typescript/bin.test.mjs
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Bridge, Told, headersFor, refusal } from "./bin/bridge.mjs";
import { options, plan } from "./bin/xcp.mjs";

const { version } = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));
const host = { home: "/home/a", uid: 501, gid: 20, real: (p) => `/real/${p}` };
const ask = (line, env = {}) => plan(line.split(" "), env, host);
const ok = "--domain gw.example.org --cert c.pem --key k.pem";

const line = ask(`${ok} --open --list --detach`).args.join(" ");
assert.ok(line.includes(`ghcr.io/agi-gateway/xcp:${version} -m ops.run_gateway --domain gw.example.org`));
assert.ok(line.includes("source=/real/c.pem,target=/tls/cert.pem,readonly"));
assert.ok(line.includes("source=/home/a/.xcp/gateway/gw.example.org,target=/var/lib/xcp "), "state is kept");
assert.ok(line.includes("--restart unless-stopped") && line.endsWith("--open --list"));
for (const held of ["--read-only", "--cap-drop ALL", "no-new-privileges", "--user 501:20"]) assert.ok(line.includes(held));

// A setting is passed by name. Its value is not on the command line.
const secret = ask(ok, { XCP_MANDATE_SIGNERS: "0xabc", HOME: "/x", "XCP_A=B": "no" }).args.join(" ");
assert.ok(secret.includes("--env XCP_MANDATE_SIGNERS ") && !secret.includes("0xabc") && !secret.includes("XCP_A="));

for (const [bad, why] of [["--domain gw.example.org --cert c.pem", /--key is missing/],
  ["--domain --cert c.pem --key k.pem", /--domain needs a value/],
  ["--domain a;b --cert c.pem --key k.pem", /not a domain/], [`${ok} --port x`, /number/]]) {
  assert.throws(() => ask(bad), why);
}
assert.throws(() => plan(ok.split(" "), {}, { ...host, real: () => { throw new Error("x"); } }), /cannot be read/);

// As npx runs it: through a link, which must not stop it from starting.
const at = join(mkdtempSync(join(tmpdir(), "xcp-")), "xcp");
symlinkSync(fileURLToPath(new URL("./bin/xcp.mjs", import.meta.url)), at);
const cert = fileURLToPath(import.meta.url);
assert.match(execFileSync(process.execPath, [at, "gateway", "--domain", "gw.example.org", "--cert", cert,
  "--key", cert, "--dry-run"], { encoding: "utf8" }), /^docker run /);

// ── mcp ── (tests/test_bridge.py runs it against a real gateway)
assert.deepEqual(options(["https://a.example", "--upstream=github"]), { gateway: "https://a.example", upstream: "github" });
for (const bad of [[], ["a", "b"], ["a", "--upstream"], ["a", "--upstream", "--x"], ["a", "--key", "v"]]) assert.throws(() => options(bad));
for (const bad of [{ gateway: "http://a.example" }, { gateway: "https://u:p@a.example" }, { gateway: "a.example", upstream: "../x" },
  { gateway: "a.example", credential: "k" }, { gateway: "a.example", upstream: "x", credential: "a\nb" }]) {
  assert.throws(() => new Bridge(bad), Told);
}
const call = { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "é", _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" } } };
assert.deepEqual(headersFor(call), { "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "=?base64?w6k=?=" });
assert.deepEqual(headersFor({ method: "tools/list" }, "2025-11-25"), { "MCP-Protocol-Version": "2025-11-25" });
assert.equal(refusal(call, "no").result.isError, true);
assert.equal(refusal({ id: 1, method: "tools/list" }, "no").error.message, "no");
console.log("bin: ok");
