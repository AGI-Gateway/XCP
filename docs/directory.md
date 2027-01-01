# Directory

A public list of gateways, as a page and as JSON. It looks at each one from outside every
two minutes, the way a peer would.

```bash
ROLE=directory XCP_DIRECTORY_NODES=use1.example.org,eun1.example.org \
XCP_DIRECTORY_FILE=/var/lib/xcp/nodes.json ./entrypoint.sh
```

| | |
|---|---|
| `GET /` | The page, with a form to add a gateway |
| `GET /v1/nodes` | The list. Any web page may read it |
| `POST /v1/nodes` | `{"domain": "gateway.example.org"}` checks it now and lists it if it passes |

## Join

Run a gateway with `XCP_NODE_KEY` and `XCP_NODE_DOMAIN`, then post its domain. To peer with
the gateways you find here, put them in `XCP_SEED_PEERS`. Your gateway introduces itself,
and each side verifies the other.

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
- It is one process with one file. It can be down without any gateway noticing.
