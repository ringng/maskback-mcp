# maskback-mcp

100% network-free, zero-outbound-request local stdio MCP server for deterministic PII redaction and restoration.

## Core Guarantees (R1-R5)
- **R1 - Zero Outbound Requests:** Runs strictly over local stdio. No telemetry, no analytics, no remote API calls.
- **R2 - Deterministic & Reversible:** Replaces sensitive values and custom terms with stable tokens and restores them 1:1 locally.
- **R3 - No Install Scripts:** Clean package with zero preinstall / install / postinstall hooks.
- **R4 - Synthetic-Only Verification:** All tests and fixtures use synthetic placeholder data exclusively.
- **R5 - Offline-First Workflow:** Pair with MaskBack (https://ringng.github.io/maskback/) standalone offline editions for air-gapped workflows.

## Quickstart (Claude Desktop / MCP Clients)

Add to your claude_desktop_config.json:

```json
{
  "mcpServers": {
    "maskback": {
      "command": "npx",
      "args": ["-y", "maskback-mcp@0.1.0"]
    }
  }
}
```
