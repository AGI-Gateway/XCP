#!/usr/bin/env node
/**
 * xcp mcp — let an agent use a gateway: see bridge.mjs.
 *
 * xcp gateway — run a public gateway in a container, with the settings of the production
 * profile. The gateway is the signed image of the same version as this package. This file
 * turns paths into mounts and passes the rest on; ops/run_gateway.py does the work.
 *
 *     npx @agi-gateway/xcp gateway --domain gw.example.org \
 *       --cert fullchain.pem --key privkey.pem --open --list
 *
 * `gateway` needs Docker. No dependencies.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { Bridge, Told, serve } from "./bridge.mjs";

const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const IMAGE = `ghcr.io/agi-gateway/xcp:${version}`;

const HELP = `Run a public XCP gateway. Needs Docker, a domain that points here, and its certificate.

  npx @agi-gateway/xcp gateway --domain gw.example.org --cert fullchain.pem --key privkey.pem --open --list

  --domain NAME      the gateway's public name
  --cert, --key      its certificate with the chain, and the key (PEM files)
  --open             let anyone in, to Hell
  --agents-ca FILE   the authority that signs your own agents' certificates
  --list [URL]       add it to a public directory once it answers (default https://xcp.one)
  --state DIR        where its identity and records are kept (default ~/.xcp/gateway/NAME)
  --port N           port on this machine (default 443)
  --detach           keep it running in the background, and after a restart
  --dry-run          print the docker command and do nothing

Other options are those of \`xcp gateway\`, and XCP_ variables are passed on.
`;

const COMMANDS = `xcp mcp GATEWAY      let an agent use a gateway's tools. Start it from an MCP client.
xcp gateway ...      run a gateway of your own.

Each has its own --help.
`;

const MCP_HELP = `Let an agent that starts MCP servers as local programs use an XCP gateway.

  npx @agi-gateway/xcp mcp https://gateway.example [--upstream NAME]

  --upstream NAME           only this tool server, such as github
  XCP_UPSTREAM_CREDENTIAL   your own key for that server. The gateway passes it on
                            and does not keep it

It joins the gateway by itself and keeps its key in ~/.xcp. Public gateways are listed
at https://xcp.one.
`;

class Wrong extends Error {}

/** What `mcp` was asked for. */
export function options(argv) {
  const o = { gateway: "", upstream: "" };
  for (let i = 0; i < argv.length; i++) {
    const [flag, ...eq] = argv[i].split("=");
    if (flag === "--upstream") {
      o.upstream = eq.length ? eq.join("=") : argv[++i] ?? "";
      if (!o.upstream || o.upstream.startsWith("--")) throw new Wrong("--upstream needs a name");
    } else if (argv[i].startsWith("-")) throw new Wrong(`there is no option ${flag}`);
    else if (o.gateway) throw new Wrong("name one gateway");
    else o.gateway = argv[i];
  }
  if (!o.gateway) throw new Wrong("name a gateway. Public ones are listed at https://xcp.one");
  return o;
}

async function bridge(argv) {
  const say = (text) => console.error(`[xcp] ${text}`);       // stdout is for MCP alone
  try {
    await serve(new Bridge({ ...options(argv), credential: process.env.XCP_UPSTREAM_CREDENTIAL ?? "", log: say, version }));
    return 0;
  } catch (e) {
    if (!(e instanceof Wrong || e instanceof Told)) throw e;
    say(e.message);
    return 1;
  }
}

/** The docker arguments for these options. Touches nothing. */
export function plan(argv, env = process.env, { home = homedir(), uid = process.getuid?.() ?? 10001,
  gid = process.getgid?.() ?? 10001, real = realpathSync } = {}) {
  const o = { port: "443" }, rest = [];
  const mine = new Set(["domain", "cert", "key", "agents-ca", "state", "port"]);
  for (let i = 0; i < argv.length; i++) {
    const [flag, ...eq] = argv[i].split("=");
    const name = flag.slice(2);
    if (flag === "--detach" || flag === "--dry-run") o[name] = true;
    else if (flag.startsWith("--") && mine.has(name)) {
      const v = eq.length ? eq.join("=") : argv[++i];
      if (v === undefined || (!eq.length && v.startsWith("--"))) throw new Wrong(`${flag} needs a value`);
      o[name] = v;
    } else if (flag === "--host") throw new Wrong("--host is not used here; see --port");
    else rest.push(argv[i]);
  }
  for (const need of ["domain", "cert", "key"]) if (!o[need]) throw new Wrong(`--${need} is missing`);
  if (!/^[A-Za-z0-9.-]+$/.test(o.domain)) throw new Wrong(`${o.domain} is not a domain name`);
  if (!/^\d+$/.test(o.port)) throw new Wrong("--port is a number");
  const state = resolve(o.state ?? join(home, ".xcp", "gateway", o.domain.toLowerCase()));
  const file = (p) => {
    try { return real(p); } catch { throw new Wrong(`${p} cannot be read`); }
  };
  const mount = (from, to, ro = true) => {
    if (from.includes(",")) throw new Wrong(`${from}: Docker cannot mount a path with a comma`);
    return ["--mount", `type=bind,source=${from},target=${to}${ro ? ",readonly" : ""}`];
  };
  const args = ["run", "--name", `xcp-${o.domain.toLowerCase()}`, "--stop-timeout", "45",
    ...(o.detach ? ["--detach", "--restart", "unless-stopped"] : ["--rm", "--init"]),
    "--publish", `${o.port}:8080`, "--user", `${uid}:${gid}`,
    "--read-only", "--tmpfs", "/tmp:size=64m,noexec", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges", "--pids-limit", "512",
    ...mount(file(o.cert), "/tls/cert.pem"), ...mount(file(o.key), "/tls/key.pem"),
    ...(o["agents-ca"] ? mount(file(o["agents-ca"]), "/tls/agents-ca.pem") : []),
    ...mount(state, "/var/lib/xcp", false),
    // By name only, so that no value is in the process list.
    ...Object.keys(env).filter((k) => /^XCP_[A-Z0-9_]+$/.test(k)).sort().flatMap((k) => ["--env", k]),
    "--env", "HOME=/tmp", "--env", "XCP_TLS_CERT=/tls/cert.pem", "--env", "PORT=8080",
    "--entrypoint", "python", IMAGE, "-m", "ops.run_gateway", "--domain", o.domain,
    "--cert", "/tls/cert.pem", "--key", "/tls/key.pem",
    ...(o["agents-ca"] ? ["--agents-ca", "/tls/agents-ca.pem"] : []),
    "--state", "/var/lib/xcp", "--port", "8080", ...rest];
  return { args, state, dry: Boolean(o["dry-run"]) };
}

export function main(argv) {
  const [command, ...rest] = argv;
  const help = { gateway: HELP, mcp: MCP_HELP }[command];
  if (!help || rest.includes("--help") || rest.includes("-h")) {
    (help || command === "--help" || !command ? console.log : console.error)(help ?? COMMANDS);
    return help || command === "--help" ? 0 : 2;
  }
  if (command === "mcp") return bridge(rest);
  try {
    const { args, state, dry } = plan(rest);
    if (dry) {
      console.log(["docker", ...args].map((a) => (/^[\w@%+=:,./-]+$/.test(a) ? a
        : `'${a.replaceAll("'", "'\\''")}'`)).join(" "));
      return 0;
    }
    mkdirSync(state, { recursive: true, mode: 0o700 });
    // Run again after a renewal, it takes the place of the one in the background.
    if (args.includes("--detach")) spawnSync("docker", ["rm", "--force", args[args.indexOf("--name") + 1]], { stdio: "ignore" });
    const r = spawnSync("docker", args, { stdio: "inherit" });
    if (r.error?.code === "ENOENT") throw new Wrong("Docker is not installed: https://docs.docker.com/get-docker/");
    if (r.error) throw r.error;
    return r.status ?? 1;
  } catch (e) {
    if (!(e instanceof Wrong)) throw e;
    console.error(`cannot start: ${e.message}`);
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  process.exitCode = await main(process.argv.slice(2));
}
