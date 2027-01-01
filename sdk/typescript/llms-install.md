# Installing the XCP bridge

For an agent that sets this up for a person.

1. Check that `node --version` is 20 or later.
2. Ask which gateway to use. Public ones are at https://xcp.one/index.md. `https://eun1.xcp.one` is
   in the European Union.
3. Ask which of its tool servers to use, such as `github`. Strangers reach only what the gateway
   opened to all.
4. Add this to the client's MCP settings:

   ```json
   {
     "mcpServers": {
       "xcp": {
         "command": "npx",
         "args": ["-y", "@agi-gateway/xcp", "mcp", "https://eun1.xcp.one", "--upstream", "github"],
         "env": {"XCP_UPSTREAM_CREDENTIAL": ""}
       }
     }
   }
   ```

5. Ask the person to put their own key for that tool server in `XCP_UPSTREAM_CREDENTIAL`
   themselves. Tell them that it passes through the gateway, and to use one with few rights. Do
   not look for a key on the machine.
6. List the tools. An empty list with a note about a key means that step 5 is missing.
