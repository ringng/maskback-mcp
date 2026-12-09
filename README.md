# maskback-mcp

100% local, zero-dependency MCP (`stdio`) server for deterministic reversible PII redaction (`mask_text`) and 1:1 token restoration (`restore_text`).

Powered by the MIT-licensed MaskBack core engine (`src/maskback-engine.mjs`).

## Local Privacy Guarantees (R1–R5)

- **R1 — Zero Outbound Requests:** Pure local regex detection and replacement. No HTTP clients, no `fetch`, no telemetry, no analytics.
- **R2 — Zero Dependencies & Zero Install Scripts:** Zero runtime npm dependencies and no `preinstall`, `install`, or `postinstall` scripts.
- **R3 — Local-First `stdio` Execution:** Communicates exclusively over local `stdin`/`stdout` using JSON-RPC 2.0.
- **R4 — Session-Scoped In-Memory Vault:** Token mappings live strictly in process RAM for the active MCP session and are discarded on exit.
- **R5 — Deterministic 1:1 Reversible Tokens:** Replaces Emails, Phones, Currency Amounts, Dates, IDs/SSNs/HKIDs, IPv4 addresses, and Custom Terms with consistent tokens (`[EMAIL_1]`, `[AMOUNT_1]`, `[TERM_1]`, etc.) for exact 1:1 restoration.

## Tools

- `mask_text`: Redacts sensitive PII and optional `customTerms` into deterministic tokens.
- `restore_text`: Restores MaskBack tokens back to their original values from the current session vault.

## Claude Desktop Configuration

Add the following to your `claude_desktop_config.json`:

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

## Verify Locally

```bash
npm test
```

## License

MIT — see [LICENSE](./LICENSE).
