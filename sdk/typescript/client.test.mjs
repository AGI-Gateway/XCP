/**
 * client.test.mjs — what the client sends, and when it sends it again.
 *
 *     node sdk/typescript/client.test.mjs
 */
import assert from "node:assert/strict";
import { XCPClient } from "./src/index.mjs";

const FP = "0x" + "ab".repeat(32);

function gateway(...answers) {
  const sent = [];
  const fetch = async (url, init) => {
    sent.push({ url, headers: init.headers, body: init.body });
    const [status, body] = answers[Math.min(sent.length, answers.length) - 1];
    return new Response(typeof body === "string" ? body : JSON.stringify(body),
      { status, headers: { "retry-after": "0" } });
  };
  return { sent, client: new XCPClient("http://gw/", { agentId: 7, footprint: FP }, { fetch }) };
}

const tests = {
  async "a call whose answer was lost is not sent again"() {
    for (const status of [502, 503, 504]) {
      const { sent, client } = gateway([status, { error: "upstream unreachable", reason: "unknown" }]);
      await assert.rejects(client.callTool("s", "pay", { cents: 5 }),
        (e) => e.status === status && e.reason === "upstream unreachable: unknown");
      assert.equal(sent.length, 1);
    }
  },
  async "a call that was not run is sent again under the same key"() {
    const { sent, client } = gateway([429, { error: "slow down" }], [200, { result: 1 }]);
    assert.deepEqual(await client.callTool("s", "pay"), { result: 1 });
    const keys = sent.map((s) => s.headers["Idempotency-Key"]);
    assert.equal(keys.length, 2);
    assert.ok(keys[0] && keys[0] === keys[1]);
    await client.callTool("s", "pay");
    assert.notEqual(sent[2].headers["Idempotency-Key"], keys[0], "a new call is a new call");
    await client.callTool("s", "pay", {}, { idempotencyKey: "mine" });
    assert.equal(sent[3].headers["Idempotency-Key"], "mine");
  },
  async "neither is a delegation or a chain"() {
    const { sent, client } = gateway([502, {}]);
    await assert.rejects(client.delegate("bob", {}));
    await assert.rejects(client.chainTools("a", "b", {}));
    assert.equal(sent.length, 2);
  },
  async "opening a session may be retried, with the exact agent number"() {
    const big = (2n ** 200n + 1n).toString();
    const { sent, client } = gateway([502, "<html>bad gateway</html>"], [200, { sessionId: "x" }]);
    client.identity.agentId = BigInt(big);
    assert.equal((await client.connect()).sessionId, "x");
    assert.equal(sent.length, 2);
    assert.ok(sent[0].body.includes(`"agentId":${big},"chainId":8453,"footprint":"${FP}"`));
    JSON.parse(sent[0].body);
  },
  async "a refusal is final, and a page that is not JSON is still a reason"() {
    const { sent, client } = gateway([403, "nope"]);
    await assert.rejects(client.callTool("s", "t"), (e) => e.status === 403 && e.reason === "nope");
    assert.equal(sent.length, 1);
  },
};

let failed = 0;
for (const [name, run] of Object.entries(tests)) {
  try { await run(); console.log(`  PASS ${name}`); } catch (e) { failed += 1; console.log(`  FAIL ${name}: ${e.message}`); }
}
process.exit(failed ? 1 : 0);
