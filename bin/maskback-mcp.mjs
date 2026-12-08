#!/usr/bin/env node
/**
 * maskback-mcp — Local stdio MCP server for deterministic PII redaction & restoration.
 * 100% offline, zero external dependencies, zero outbound network requests.
 */

import readline from "node:readline";
import {
  createMaskBackEngine,
  DEFAULT_CATEGORIES,
  TOKEN_REGEX
} from "../src/maskback-engine.mjs";

const SERVER_INFO = {
  name: "maskback-mcp",
  version: "0.1.0"
};

const PROTOCOL_VERSION = "2024-11-05";

const TOOLS = [
  {
    name: "mask_text",
    description:
      "Deterministically redact sensitive PII and custom terms into reversible tokens ([EMAIL_1], [PHONE_1], [TERM_1], etc.) locally in memory with zero outbound network requests.",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "Input text to redact locally."
        },
        customTerms: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of custom terms/names to redact as [TERM_n]."
        },
        categories: {
          type: "array",
          items: {
            type: "string",
            enum: DEFAULT_CATEGORIES
          },
          description:
            "Optional subset of categories to redact. Defaults to EMAIL, IP, ID, PHONE, AMOUNT, DATE, TERM."
        }
      },
      required: ["text"],
      additionalProperties: false
    }
  },
  {
    name: "restore_text",
    description:
      "Restore deterministic MaskBack tokens ([EMAIL_1], [TERM_1], etc.) back to their original values locally using the in-memory session mapping (or optional explicit mappings).",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "Text containing MaskBack tokens to restore."
        },
        mappings: {
          type: "array",
          items: {
            type: "object",
            properties: {
              token: { type: "string" },
              type: { type: "string" },
              value: { type: "string" }
            },
            required: ["token", "value"]
          },
          description:
            "Optional explicit token mappings array (as returned by mask_text) for fallback restoration."
        }
      },
      required: ["text"],
      additionalProperties: false
    }
  }
];

const engine = createMaskBackEngine();

function send(message) {
  process.stdout.write(JSON.stringify(message) + "\n");
}

function sendResult(id, result) {
  send({ jsonrpc: "2.0", id, result });
}

function sendError(id, code, message) {
  send({ jsonrpc: "2.0", id, error: { code, message } });
}

function applyFallbackMappings(text, baseResult, explicitMappings) {
  if (!Array.isArray(explicitMappings) || explicitMappings.length === 0) {
    return baseResult;
  }
  if (baseResult.unknownTokens.length === 0) {
    return baseResult;
  }

  const lookup = new Map();
  for (const entry of explicitMappings) {
    if (entry && typeof entry.token === "string" && typeof entry.value === "string") {
      lookup.set(entry.token, entry.value);
    }
  }

  const unknownSet = new Set(baseResult.unknownTokens);
  let extraCount = 0;
  const remainingUnknown = new Set();
  const restored = baseResult.restored.replace(TOKEN_REGEX, (token) => {
    if (!unknownSet.has(token)) {
      return token;
    }
    if (lookup.has(token)) {
      extraCount++;
      return lookup.get(token);
    }
    remainingUnknown.add(token);
    return token;
  });

  return {
    restored,
    count: baseResult.count + extraCount,
    unknownTokens: Array.from(remainingUnknown)
  };
}

function handleToolCall(id, params) {
  const toolName = params?.name;
  const args = params?.arguments ?? {};

  if (toolName === "mask_text") {
    if (typeof args.text !== "string") {
      return sendError(id, -32602, "Invalid params: 'text' must be a string.");
    }
    if (args.customTerms !== undefined) {
      if (!Array.isArray(args.customTerms)) {
        return sendError(id, -32602, "Invalid params: 'customTerms' must be an array of strings.");
      }
      engine.setCustomTerms(args.customTerms);
    }
    const categories = Array.isArray(args.categories) ? args.categories : DEFAULT_CATEGORIES;
    const { masked, count } = engine.mask(args.text, categories);
    const mappings = engine.getMappings();

    return sendResult(id, {
      content: [
        {
          type: "text",
          text: JSON.stringify({ masked, count, mappings }, null, 2)
        }
      ]
    });
  }

  if (toolName === "restore_text") {
    if (typeof args.text !== "string") {
      return sendError(id, -32602, "Invalid params: 'text' must be a string.");
    }
    const baseResult = engine.restore(args.text);
    const finalResult = applyFallbackMappings(args.text, baseResult, args.mappings);

    return sendResult(id, {
      content: [
        {
          type: "text",
          text: JSON.stringify(finalResult, null, 2)
        }
      ]
    });
  }

  return sendError(id, -32602, `Unknown tool: ${String(toolName)}`);
}

function handleMessage(rawLine) {
  const line = rawLine.trim();
  if (!line) return;

  let req;
  try {
    req = JSON.parse(line);
  } catch {
    sendError(null, -32700, "Parse error");
    return;
  }

  if (!req || typeof req !== "object" || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    if (req && Object.prototype.hasOwnProperty.call(req, "id")) {
      sendError(req.id ?? null, -32600, "Invalid Request");
    }
    return;
  }

  const { id, method, params } = req;
  const isNotification = !Object.prototype.hasOwnProperty.call(req, "id");

  try {
    if (method === "initialize") {
      if (isNotification) return;
      return sendResult(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO
      });
    }

    if (method === "notifications/initialized" || method.startsWith("notifications/")) {
      return;
    }

    if (method === "ping") {
      if (isNotification) return;
      return sendResult(id, {});
    }

    if (method === "tools/list") {
      if (isNotification) return;
      return sendResult(id, { tools: TOOLS });
    }

    if (method === "tools/call") {
      if (isNotification) return;
      return handleToolCall(id, params);
    }

    if (!isNotification) {
      sendError(id, -32601, `Method not found: ${method}`);
    }
  } catch (err) {
    if (!isNotification) {
      sendError(id, -32000, err instanceof Error ? err.message : String(err));
    }
  }
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity
});

rl.on("line", handleMessage);
