import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { createMaskBackEngine } from "../src/maskback-engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const BIN_PATH = path.join(ROOT_DIR, "bin", "maskback-mcp.mjs");
const PKG_PATH = path.join(ROOT_DIR, "package.json");

// Strictly synthetic RFC-reserved / placeholder data (R4)
const SYNTHETIC_SAMPLE = [
  "Project: Project Helios (Internal Code: Helios-Alpha)",
  "Primary Contact: alice.synthetic@example.org | CC: alice.synthetic@example.org",
  "Phone: +852 9123 4567 | Origin IP: 192.0.2.42",
  "Synthetic IDs: 123-45-6789 and A123456(7)",
  "Contract Value: $145,000 USD effective 2026-12-01"
].join("\n");

const SYNTHETIC_CUSTOM_TERMS = ["Project Helios", "Helios-Alpha"];

function testEngineContract() {
  const engine = createMaskBackEngine();
  engine.setCustomTerms(SYNTHETIC_CUSTOM_TERMS);

  const maskRes = engine.mask(SYNTHETIC_SAMPLE);
  assert.equal(typeof maskRes.masked, "string");
  assert.equal(typeof maskRes.count, "number");
  assert.ok(maskRes.count >= 9, `Expected >= 9 redactions, got ${maskRes.count}`);

  assert.ok(!maskRes.masked.includes("alice.synthetic@example.org"));
  assert.ok(!maskRes.masked.includes("Project Helios"));
  assert.ok(!maskRes.masked.includes("Helios-Alpha"));
  assert.ok(!maskRes.masked.includes("+852 9123 4567"));
  assert.ok(!maskRes.masked.includes("192.0.2.42"));
  assert.ok(!maskRes.masked.includes("123-45-6789"));
  assert.ok(!maskRes.masked.includes("A123456(7)"));
  assert.ok(!maskRes.masked.includes("$145,000 USD"));
  assert.ok(!maskRes.masked.includes("2026-12-01"));

  const mappings = engine.getMappings();
  assert.ok(Array.isArray(mappings));
  assert.ok(mappings.length >= 8);
  for (const entry of mappings) {
    assert.equal(typeof entry.token, "string");
    assert.equal(typeof entry.type, "string");
    assert.equal(typeof entry.value, "string");
  }

  const restoreRes = engine.restore(maskRes.masked);
  assert.equal(restoreRes.restored, SYNTHETIC_SAMPLE);
  assert.ok(restoreRes.count >= 9);
  assert.deepEqual(restoreRes.unknownTokens, []);

  engine.clearSession();
  assert.equal(engine.getMappings().length, 0);
}

function testPackageAndOfflineHygiene() {
  const pkg = JSON.parse(fs.readFileSync(PKG_PATH, "utf8"));
  const scripts = pkg.scripts || {};
  for (const forbidden of ["preinstall", "install", "postinstall", "prepare"]) {
    assert.equal(scripts[forbidden], undefined, `Forbidden lifecycle script found: ${forbidden}`);
  }

  const stat = fs.statSync(BIN_PATH);
  assert.ok((stat.mode & 0o111) !== 0, "bin/maskback-mcp.mjs must have executable permission");

  const binSrc = fs.readFileSync(BIN_PATH, "utf8");
  const engineSrc = fs.readFileSync(path.join(ROOT_DIR, "src", "maskback-engine.mjs"), "utf8");
  for (const src of [binSrc, engineSrc]) {
    assert.ok(!/\bfetch\s*\(/.test(src), "No fetch() calls permitted");
    assert.ok(!/node:(?:http|https|net|tls|dns|dgram)/.test(src), "No network modules permitted");
  }
}

function createMcpClient() {
  const child = spawn(process.execPath, [BIN_PATH], {
    stdio: ["pipe", "pipe", "pipe"]
  });

  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  const pending = new Map();

  rl.on("line", (line) => {
    if (!line.trim()) return;
    const msg = JSON.parse(line);
    if (Object.prototype.hasOwnProperty.call(msg, "id") && pending.has(msg.id)) {
      const { resolve } = pending.get(msg.id);
      pending.delete(msg.id);
      resolve(msg);
    }
  });

  function request(id, method, params) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Timed out waiting for response to ${method} (id=${id})`));
      }, 3000);

      pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        }
      });

      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }

  function notify(method, params) {
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
  }

  async function close() {
    rl.close();
    child.stdin.end();
    await new Promise((resolve) => child.once("close", resolve));
  }

  return { request, notify, close };
}

async function testStdioMcpRoundTrip() {
  const client = createMcpClient();
  try {
    // 1. Initialize handshake
    const initRes = await client.request(1, "initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "synthetic-test-client", version: "1.0.0" }
    });
    assert.equal(initRes.result.serverInfo.name, "maskback-mcp");
    assert.ok(initRes.result.capabilities.tools);

    client.notify("notifications/initialized", {});

    // 2. List tools
    const listRes = await client.request(2, "tools/list", {});
    const toolNames = listRes.result.tools.map((t) => t.name);
    assert.deepEqual(toolNames, ["mask_text", "restore_text"]);

    // 3. Call mask_text
    const maskCall = await client.request(3, "tools/call", {
      name: "mask_text",
      arguments: {
        text: SYNTHETIC_SAMPLE,
        customTerms: SYNTHETIC_CUSTOM_TERMS
      }
    });
    assert.ok(!maskCall.error, `Unexpected error: ${JSON.stringify(maskCall.error)}`);
    const maskPayload = JSON.parse(maskCall.result.content[0].text);
    assert.equal(typeof maskPayload.masked, "string");
    assert.ok(maskPayload.count >= 9);
    assert.ok(!maskPayload.masked.includes("alice.synthetic@example.org"));
    assert.ok(!maskPayload.masked.includes("Project Helios"));
    assert.ok(!maskPayload.masked.includes("Helios-Alpha"));
    assert.ok(Array.isArray(maskPayload.mappings));
    assert.ok(maskPayload.mappings.length >= 8);

    // 4. Call restore_text in same session (in-memory mapping)
    const restoreCall = await client.request(4, "tools/call", {
      name: "restore_text",
      arguments: {
        text: maskPayload.masked
      }
    });
    assert.ok(!restoreCall.error, `Unexpected error: ${JSON.stringify(restoreCall.error)}`);
    const restorePayload = JSON.parse(restoreCall.result.content[0].text);
    assert.equal(restorePayload.restored, SYNTHETIC_SAMPLE);
    assert.deepEqual(restorePayload.unknownTokens, []);

    // 5. Verify fresh session fallback restoration with explicit mappings
    const freshClient = createMcpClient();
    try {
      await freshClient.request(1, "initialize", {});
      const fallbackCall = await freshClient.request(2, "tools/call", {
        name: "restore_text",
        arguments: {
          text: maskPayload.masked,
          mappings: maskPayload.mappings
        }
      });
      const fallbackPayload = JSON.parse(fallbackCall.result.content[0].text);
      assert.equal(fallbackPayload.restored, SYNTHETIC_SAMPLE);
      assert.deepEqual(fallbackPayload.unknownTokens, []);
    } finally {
      await freshClient.close();
    }

    // 6. Verify unknown tool error handling
    const errCall = await client.request(5, "tools/call", {
      name: "nonexistent_tool",
      arguments: {}
    });
    assert.ok(errCall.error);
    assert.equal(errCall.error.code, -32602);
  } finally {
    await client.close();
  }
}

testEngineContract();
testPackageAndOfflineHygiene();
await testStdioMcpRoundTrip();

console.log("✅ All synthetic maskback-mcp tests (engine contract, offline hygiene, stdio MCP round-trip) passed!");
