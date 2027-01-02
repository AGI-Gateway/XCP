# Directory

A public list of gateways, for people and for agents. It looks at each one from outside every
two minutes, the way a peer would.

```bash
ROLE=directory XCP_DIRECTORY_NODES=use1.example.org,eun1.example.org \
XCP_DIRECTORY_FILE=/var/lib/xcp/nodes.json ./entrypoint.sh
```

| | |
|---|---|
| `GET /` | The page, with a form to add a gateway. Markdown or JSON if the caller asks for that and not HTML |
| `GET /v1/nodes` | The list. Any web page may read it |
| `POST /v1/nodes` | `{"domain": "gateway.example.org"}` checks it now and lists it if it passes |
| `GET /v1/checks` | How each integration did in [synthetic checks](#synthetic-checks), if this directory has any |
| `POST /v1/checks` | A signed report from one of the agents that make them |
| `POST /mcp` | The same as an MCP server, open to anyone: `list_gateways`, `how_to_use_a_gateway`, `how_to_run_a_gateway`, `add_gateway` |
| `/index.md`, `/llms.txt` | The page as Markdown, and a short guide for language models |
| `/openapi.json` | The API |
| `/favicon.ico`, `/icon.png` | The logo in the browser's tab. The title there is `XCP_DIRECTORY_NAME` |
| `/.well-known/api-catalog`, `/.well-known/ai-catalog.json`, `/mcp/server-card` | Where programs look for the above |

## Join

`xcp gateway --domain gw.example.org … --list` runs a gateway and lists it. For one that runs
already, post its domain. It needs `XCP_NODE_KEY` and `XCP_NODE_DOMAIN`. To peer with
the gateways you find here, put them in `XCP_SEED_PEERS`. Your gateway introduces itself,
and each side verifies the other.

## Names

With `XCP_DIRECTORY_DOMAIN=example.net`, a gateway that joins as `gw.acme.example` can also be
reached at `gw-acme-example.example.net`. The directory answers there with a redirect (307), and
the agent then connects to the gateway directly, with its own certificate.

- **The name is made from the gateway's own domain.** Nobody chooses one, so nobody can ask for
  a name that looks like somebody else's.
- **It works only while the gateway passes its checks**, and goes when the listing does. Nobody
  else's server holds a certificate for your domain.
- It needs a wildcard DNS record to the directory, and a certificate for each name.
  [On AWS](https://github.com/AGI-Gateway/XCP/blob/main/deploy/aws/README.md) the server gets those, five new ones a day. A new name
  works after a few minutes. `www` gets one too, and leads to the directory.
- A client has to follow redirects, and first sends its request, a vendor key included, to the
  directory. `xcp join` and anything that pins an address should use the gateway's own domain.
- A browser page on another site can't use these names: browsers don't follow a redirect of a
  preflight.

## Synthetic checks

A directory can also show which integrations work and how fast. Its operator runs
[agents](https://github.com/AGI-Gateway/XCP/blob/main/deploy/agentcore/README.md) that call each vendor through the gateways and report
here. `XCP_DIRECTORY_CHECKERS` names the file with their public keys.

| Shown | Means |
|---|---|
| Healthy | A test account signed in and got its answer, through every gateway tried |
| Reachable, not signed in | The vendor answered by asking for a key. Nothing behind that was tested |
| Partly available, not available | Some gateways got no answer, or none did |
| Not tested, no recent check | Nobody has looked, or not lately |
| Your own address | Each customer has a different one, so a shared gateway can't offer it |

- **It is not traffic of real callers, and not the vendor's own status.**
- A report holds the integration, the gateway, the time, one of a few fixed reasons,
  milliseconds and how many tools were offered. Anything else is refused. Reports are kept for seven days.
- The healthy ones come first, in green, and the one that offers most tools is at the top. The count
  is what the test account was offered. Then those that answer, in amber, and those that don't, in red.
- Availability is how many checks got an answer, and the typical time is the median of those. The
  page shows just these. `/v1/checks` also has the number of checks, and the time that 95% kept to.

## What a listing means

At the time shown, the domain served a node record signed by the identity it names and
bound to the certificate the domain presents. That is all.

- **Listed is not endorsed.** Operator, location and integrations are what a gateway says
  about itself. No gateway trusts another because it is listed.
- **Nothing depends on this.** There can be many directories, or none. A gateway works the
  same without one.
- One identity has one listing. If a listed domain changes identity, it is shown as failing.
- A gateway that joined and then fails for seven days is dropped. Those in
  `XCP_DIRECTORY_NODES` stay, and show as failing.
- Five requests to join a minute from one address, sixty in all, and 1,000 gateways.
  Someone with many domains can still fill it.
- To remove one, stop the service, take it out of the file and start again.
- A marketplace may want proof that you run the domain. Put its token in `XCP_DIRECTORY_PROOFS`,
  such as `{"openai-apps-challenge": "token"}`, and it is at `/.well-known/openai-apps-challenge`.
- Visitors' addresses are in its logs. Put the address of your privacy notice in
  `XCP_PRIVACY_NOTICE`, and the page links to it.
- It is one process with one file. It can be down without any gateway noticing.
