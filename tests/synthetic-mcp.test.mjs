import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const BIN_PATH = path.join(ROOT_DIR, "bin", "maskback-mcp.mjs");
const PKG_PATH = path.join(ROOT_DIR, "package.json");
const ENGINE_PATH = path.join(ROOT_DIR, "src", "maskback-engine.mjs");

function verifyStaticPrivacyGuards() {
  const pkg = JSON.parse(fs.readFileSync(PKG_PATH, "utf8"));
  const scripts = pkg.scripts || {};
  for (const forbidden of ["preinstall", "install", "postinstall"]) {
    assert.equal(scripts[forbidden], undefined, `Forbidden install script found: ${forbidden}`);
  }
  assert.equal(pkg.dependencies, undefined, "Expected zero runtime dependencies");

  const binSource = fs.readFileSync(BIN_PATH, "utf8");
  const engineSource = fs.readFileSync(ENGINE_PATH, "utf8");
  for (const [label, src] of [["bin/maskback-mcp.mjs", binSource], ["src/maskback-engine.mjs", engineSource]]) {
    assert.equal(/\bfetch\s*\(/.test(src), false, `${label} must not call fetch()`);
    assert.equal(/node:https?|https?:\/\//.test(src), false, `${label} must not reference http/https`);
  }
}

function createMcpClient() {
  const child = spawn(process.execPath, [BIN_PATH], {
    stdio: ["pipe", "pipe", "pipe"]
  });

  let buffer = "";
  const pending = new Map();
  let stderrOutput = "";

  child.stderr.on("data", (chunk) => {
    stderrOutput += chunk.toString("utf8");
  });

  child.stdout.on("data", (chunk) => {
    buffer += chunk.toString("utf8");
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const msg = JSON.parse(trimmed);
      if (msg.id !== undefined && pending.has(msg.id)) {
        const resolve = pending.get(msg.id);
        pending.delete(msg.id);
        resolve(msg);
      }
    }
  });

  function request(id, method, params = {}) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Timeout waiting for response to ${method} (id=${id}). stderr=${stderrOutput}`));
      }, 5000);

      pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });

      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }

  function notify(method, params = {}) {
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
  }

  async function close() {
    child.stdin.end();
    await new Promise((resolve) => child.on("close", resolve));
    assert.equal(stderrOutput, "", `Unexpected stderr output: ${stderrOutput}`);
  }

  return { request, notify, close };
}

async function runTests() {
  verifyStaticPrivacyGuards();

  const client = createMcpClient();

  try {
    // 1. initialize
    const initRes = await client.request(1, "initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "synthetic-test-client", version: "0.0.1" }
    });
    assert.equal(initRes.result.serverInfo.name, "maskback-mcp");
    assert.equal(initRes.result.serverInfo.version, "0.1.0");
    assert.ok(initRes.result.capabilities.tools);

    // 2. notifications/initialized
    client.notify("notifications/initialized");

    // 3. tools/list
    const listRes = await client.request(2, "tools/list");
    const toolNames = listRes.result.tools.map((t) => t.name);
    assert.deepEqual(toolNames, ["mask_text", "restore_text"]);

    // 4. tools/call -> mask_text (100% synthetic data)
    const syntheticInput = [
      "Synthetic Memo for Project Orion",
      "Contact: alice.synthetic@example.invalid | Phone: +1-555-019-2834",
      "Budget: $42,500 USD | Effective Date: 2026-12-09",
      "Server IP: 192.0.2.42 | Reference SSN: 000-00-1234"
    ].join("\n");

    const maskRes = await client.request(3, "tools/call", {
      name: "mask_text",
      arguments: {
        text: syntheticInput,
        customTerms: ["Project Orion"]
      }
    });
    assert.equal(maskRes.result.isError, undefined);
    const maskPayload = JSON.parse(maskRes.result.content[0].text);

    assert.equal(maskPayload.count, 7, `Expected 7 masked items, got ${maskPayload.count}`);
    for (const leaked of [
      "Project Orion",
      "alice.synthetic@example.invalid",
      "+1-555-019-2834",
      "$42,500 USD",
      "2026-12-09",
      "192.0.2.42",
      "000-00-1234"
    ]) {
      assert.equal(maskPayload.masked.includes(leaked), false, `Masked output leaked: ${leaked}`);
    }

    assert.ok(maskPayload.masked.includes("[TERM_1]"));
    assert.ok(maskPayload.masked.includes("[EMAIL_1]"));
    assert.ok(maskPayload.masked.includes("[PHONE_1]"));
    assert.ok(maskPayload.masked.includes("[AMOUNT_1]"));
    assert.ok(maskPayload.masked.includes("[DATE_1]"));
    assert.ok(maskPayload.masked.includes("[IP_1]"));
    assert.ok(maskPayload.masked.includes("[ID_1]"));

    // 5. tools/call -> restore_text (1:1 exact restoration)
    const restoreRes = await client.request(4, "tools/call", {
      name: "restore_text",
      arguments: {
        text: maskPayload.masked
      }
    });
    assert.equal(restoreRes.result.isError, undefined);
    const restorePayload = JSON.parse(restoreRes.result.content[0].text);

    assert.equal(restorePayload.count, 7);
    assert.deepEqual(restorePayload.unknownTokens, []);
    assert.equal(restorePayload.restored, syntheticInput, "1:1 restoration mismatch");

    console.log("PASS: Static privacy guards (zero install scripts, zero outbound calls)");
    console.log("PASS: MCP JSON-RPC 2.0 handshake (initialize, notifications/initialized, tools/list)");
    console.log(`PASS: mask_text redacted ${maskPayload.count}/7 synthetic items`);
    console.log(`PASS: restore_text achieved 1:1 exact restoration (${restorePayload.count}/7 tokens)`);
  } finally {
    await client.close();
  }
}

runTests().catch((err) => {
  console.error("FAIL:", err);
  process.exit(1);
});
