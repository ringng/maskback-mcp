# maskback-mcp

100% network-free, zero-outbound-request local stdio MCP server for deterministic PII redaction and restoration.

## Core Guarantees (R1-R5)
- **R1 - Zero Outbound Requests:** Runs strictly over local stdio. No telemetry, no analytics, no remote API calls.
- **R2 - Deterministic & Reversible:** Replaces sensitive values and custom terms with stable tokens and restores them 1:1 locally.
- **R3 - No Install Scripts:** Clean package with zero preinstall / install / postinstall hooks.
- **R4 - Synthetic-Only Verification:** All tests and fixtures use synthetic placeholder data exclusively.
- **R5 - Offline-First Workflow:** Pair with MaskBack (https://ringng.github.io/maskback/) standalone offline editions for air-gapped workflows.

## Quickstart (Claude Desktop / MCP Clients)

Add to your `claude_desktop_config.json`:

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

## Security & Trust Model

- **Audit Scope (Published Source Only):** Static security auditing covers the published release source code only (zero outbound network requests, zero external dependencies, and zero `preinstall` / `install` / `postinstall` lifecycle scripts).
- **Local User Privilege (Not an OS Sandbox):** As a local `stdio` MCP server, `maskback-mcp` runs with your local user account permissions when launched by an MCP client. This does not equate to OS-level sandbox isolation; evaluate running it inside a container or restricted environment if your threat model requires process isolation.
- **`smithery.yaml` Scope:** The included `smithery.yaml` file is used solely to declare local `stdio` startup arguments and involves no remote or hosted service.

## Release Integrity (v0.1.0)

Use the official npm registry hashes below to verify the published `maskback-mcp@0.1.0` tarball offline:

- **shasum (SHA-1):** `75ff071472a665f4846403dae6c8fb6d75af700b`
- **integrity (SHA-512):** `sha512-H+269BxIVQZHjgDSAphQvBnyDHtnErN1z/VNfIOwR7wdgoTPl7ZAyxwnHHQuCXNzLdziGDcBmA3mQdz1VRv74A==`
