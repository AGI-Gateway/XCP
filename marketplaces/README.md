# Marketplaces

Where the XCP connectors can be listed, and what each place needs. **Nothing here is listed by
itself.** A person with an account has to submit it, accept the terms and answer the review.

| File | |
|---|---|
| `listing.json` | The name, texts, prompts and test cases. Change these here |
| [`answers.md`](answers.md) | The same, ready to paste into a form |
| [`../plugins/xcp-gateways`](../plugins/xcp-gateways) | The plugin, in every client's format |
| `registry/`, `docker/`, `kiro/`, `grok-build.json` | What those places take |

`python scripts/build-connectors.py` writes everything but `listing.json`, the README, the icon and
the text of the skill. CI fails if they differ.

## The two connectors

| | `xcp-directory` | `xcp` |
|---|---|---|
| What | The list of gateways at `https://xcp.one/mcp` | A bridge to one gateway's tools, `npx @agi-gateway/xcp mcp` |
| Runs | On xcp.one | On the user's computer |
| Sign-in | None | A certificate, which it gets by itself |
| For | Every assistant | Agents that start local programs |

Assistants that run on someone else's servers can't use a gateway's tools yet. A gateway asks for
the caller's certificate, and they have none of the user's to show. That would need a sign-in with
OAuth in front of the gateway, which XCP does not have.

## Before the first submission

1. **Release the version in `pyproject.toml`**, so that npm has `xcp mcp`.
2. **Update xcp.one** to it. Set `XCP_PRIVACY_NOTICE` and `XCP_DIRECTORY_URL=https://xcp.one`.
3. **Check it:** `python deploy/live_check.py https://xcp.one` says what the connector answers.
4. **Settle who the publisher is.** OpenAI and Meta verify a person or an organisation, and the
   name on the listing has to match. "Safe Agentic Internet Foundation" passes only if it is
   registered, or if they accept the person behind it.

## Where, and in which order

Checked on 1 January 2027. "Reported" means that the source is a third party's guide, because the
owner's own page could not be read.

| | Place | What to do | What it needs |
|---|---|---|---|
| 1 | **[MCP Registry](https://registry.modelcontextprotocol.io)** | Run the workflow [`mcp-registry`](../.github/workflows/mcp-registry.yml) from GitHub's Actions page | Nothing more. Other directories copy from it |
| 2 | **Claude**, connector | [claude.ai/directory/manage](https://claude.ai/directory/manage), Submit new, MCP connector, `https://xcp.one/mcp` | A paid Claude plan |
| 3 | **Claude**, plugin | The same page, Plugin bundle, `AGI-Gateway/XCP`, folder `plugins/xcp-gateways` | The same. Pair it with the connector |
| 4 | **ChatGPT and Codex** | `python scripts/build-connectors.py --zip xcp-gateways.zip`, then upload at [platform.openai.com/plugins](https://platform.openai.com/plugins) | A verified developer, the token in `XCP_DIRECTORY_PROOFS`, and a demo video. The test cases are in `answers.md` |
| 5 | **Grok Bot and Cursor** | One form for both: [x.ai/bot/marketplace/submit-a-plugin](https://x.ai/bot/marketplace/submit-a-plugin) | The MCP address or this repository. Grok itself is marked as coming (reported) |
| 6 | **Grok Build** | A pull request to [xai-org/plugin-marketplace](https://github.com/xai-org/plugin-marketplace) with `grok-build.json`, and the release's commit as `sha` | Regenerate their index, as their guide says |
| 7 | **GitHub Copilot** | The external plugin form in [github/awesome-copilot](https://github.com/github/awesome-copilot/issues/new/choose), with the release's tag and commit | It works before that too, from this repository as a marketplace |
| 8 | **GitHub MCP Registry**, for VS Code | After 1, ask GitHub by email to include it (reported) | |
| 9 | **Muse** | [platform.muse.ai](https://platform.muse.ai/) | Proof of the business, a questionnaire about data, and contacts (reported). Whether it takes a server with no sign-in is not stated |
| 10 | **Google Antigravity** | Google's partner intake form (reported) | It installs from this repository without that |
| 11 | **Gemini CLI** gallery | Add the topic `gemini-cli-extension` to this repository. A crawler does the rest (reported) | |
| 12 | **Docker MCP Catalog** | A pull request to [docker/mcp-registry](https://github.com/docker/mcp-registry) with `docker/xcp-gateways` in `servers/` | |
| 13 | **Lists** | [Glama](https://glama.ai), [Smithery](https://smithery.ai) and [awesome-remote-mcp-servers](https://github.com/jaw9c/awesome-remote-mcp-servers) | Glama also copies from 1 (reported) |
| 14 | **Cline** | An issue in [cline/mcp-marketplace](https://github.com/cline/mcp-marketplace), with [`llms-install.md`](../sdk/typescript/llms-install.md) | It weighs stars and known maintainers, so later is better |
| 15 | **Kiro** | `kiro/xcp-gateways` is a power. Anyone can add it from this repository | |

**Microsoft 365 Copilot** certifies through Partner Center, and **Gemini Enterprise** has its own
review (both reported). Both are for registered companies. Copilot Studio takes the address
without a review.

**Instinct** has no marketplace and no developer page that we found. Users can send it the address
in a chat. One developer reported in October 2026 that this worked.

**Not worth it:** mcp.so and MCP Market asked for 39 and 69 US dollars for a remote server
(reported), and PulseMCP has stopped taking new ones and points to the MCP Registry.
