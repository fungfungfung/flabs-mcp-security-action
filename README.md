# F Labs MCP Server Security & Token Auditor (GitHub Action)

Zero-dependency, **strictly read-only** GitHub Action that audits remote Streamable HTTP **MCP (Model Context Protocol)** servers in CI/CD:

- Sends **ONLY** benign JSON-RPC 2.0 `initialize` + `tools/list` probes (never calls `tools/call`)
- Flags prompt-injection wording inside tool descriptions
- Audits safety annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`)
- Estimates per-turn tool-schema token bloat
- Checks HTTPS & wildcard CORS posture + SSRF private-IP blocking

## Quick Start

```yaml
name: MCP Security Audit
on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Audit MCP Endpoint
        uses: fungfungfung/flabs-mcp-security-action@v1
        with:
          endpoint: 'https://eu-compliance-suite-api-w9d7.vercel.app/mcp'
          min-score: '70'
          fail-on-error: 'false'
```

## Live Tools & Batch Scaling

- **Interactive Browser Auditor**: https://eu-compliance-suite-api-w9d7.vercel.app/mcp-audit
- **Token Cost Calculator**: https://eu-compliance-suite-api-w9d7.vercel.app/token-lab
- **Batch-audit 100+ MCP servers via Apify (`$0.01/endpoint`)**: https://apify.com/deft_pumice/mcp-server-security-auditor

## License

MIT — built by F Labs.
