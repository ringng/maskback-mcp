#!/usr/bin/env node
/**
 * MaskBack MCP Server (MIT License)
 * 100% local stdio JSON-RPC 2.0 server.
 * Zero external dependencies, zero outbound network requests, zero install scripts.
 */

import readline from "node:readline";
import { createMaskBackEngine, DEFAULT_CATEGORIES } from "../src/maskback-engine.mjs";

const SERVER_INFO = {
  name: "maskback-mcp",
  version: "0.1.0"
};

const SUPPORTED_PROTOCOL_VERSION = "2024-11-05";
const engine = createMaskBackEngine();

const TOOLS = [
  {
    name: "mask_text",
    description:
      "Deterministically redact sensitive PII (emails, phones, currency amounts, dates, IDs, IPv4 addresses, and custom terms) into reversible tokens ([EMAIL_1], [AMOUNT_1], etc.) in local session memory. Zero outbound network requests.",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "The input text containing sensitive data to redact."
        },
        customTerms: {
          type: "array",
          items: { type: "string" },
          description: "Optional custom sensitive terms (names, companies, codenames) to redact as [TERM_n]."
        },
        categories: {
          type: "array",
          items: {
            type: "string",
            enum: DEFAULT_CATEGORIES
          },
          description: "Optional subset of PII categories to redact. Defaults to all categories."
        }
      },
      required: ["text"]
    }
  },
  {
    name: "restore_text",
    description:
      "Restore MaskBack tokens ([EMAIL_1], [AMOUNT_1], etc.) back to their original values using the current local session vault.",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "The text containing MaskBack tokens to restore."
        }
      },
      required: ["text"]
    }
  }
];

function sendMessage(payload) {
  process.stdout.write(JSON.stringify(payload) + "\n");
}

function sendResult(id, result) {
  sendMessage({ jsonrpc: "2.0", id, result });
}

function sendError(id, code, message) {
  sendMessage({
    jsonrpc: "2.0",
    id,
    error: { code, message }
  });
}

function handleToolCall(params) {
  const name = params?.name;
  const args = params?.arguments ?? {};

  if (name === "mask_text") {
    if (typeof args.text !== "string") {
      return {
        isError: true,
        content: [{ type: "text", text: "Invalid argument: 'text' must be a string." }]
      };
    }

    if (Array.isArray(args.customTerms)) {
      engine.setCustomTerms(args.customTerms);
    }

    const categories = Array.isArray(args.categories)
      ? args.categories.filter((c) => DEFAULT_CATEGORIES.includes(c))
      : DEFAULT_CATEGORIES;

    const result = engine.mask(args.text, categories);
    return {
      content: [{ type: "text", text: JSON.stringify(result) }]
    };
  }

  if (name === "restore_text") {
    if (typeof args.text !== "string") {
      return {
        isError: true,
        content: [{ type: "text", text: "Invalid argument: 'text' must be a string." }]
      };
    }

    const result = engine.restore(args.text);
    return {
      content: [{ type: "text", text: JSON.stringify(result) }]
    };
  }

  return null;
}

function handleRequest(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    if (msg && msg.id !== undefined) {
      sendError(msg.id, -32600, "Invalid Request");
    }
    return;
  }

  const { id, method, params } = msg;

  // Notifications have no id and expect no response.
  if (id === undefined) {
    return;
  }

  switch (method) {
    case "initialize": {
      const clientVersion = params?.protocolVersion;
      sendResult(id, {
        protocolVersion: typeof clientVersion === "string" ? clientVersion : SUPPORTED_PROTOCOL_VERSION,
        capabilities: {
          tools: {}
        },
        serverInfo: SERVER_INFO
      });
      break;
    }

    case "ping": {
      sendResult(id, {});
      break;
    }

    case "tools/list": {
      sendResult(id, { tools: TOOLS });
      break;
    }

    case "tools/call": {
      const toolResult = handleToolCall(params);
      if (!toolResult) {
        sendError(id, -32602, `Unknown tool: ${String(params?.name)}`);
      } else {
        sendResult(id, toolResult);
      }
      break;
    }

    default: {
      sendError(id, -32601, `Method not found: ${String(method)}`);
      break;
    }
  }
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity
});

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const parsed = JSON.parse(trimmed);
    handleRequest(parsed);
  } catch {
    sendError(null, -32700, "Parse error");
  }
});
