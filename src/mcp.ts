/**
 * Stateless Streamable-HTTP MCP (Model Context Protocol, 2025-11-25) JSON-RPC 2.0 handler.
 * Features:
 * - Strict `MCP-Protocol-Version` header validation & negotiation (`2025-11-25`, `2025-06-18`)
 * - DNS-rebinding Origin validation
 * - Fail-closed authorization integration (works seamlessly with `authenticateRequest`)
 * - Strict JSON-RPC 2.0 validation (rejects `id: null`, fractional numeric IDs, notifications
 *   with `id`, batch arrays, non-object params, and oversized bodies via `readBoundedBytes`)
 * - Bounded recursive runtime JSON Schema validator with registration-time dialect enforcement
 * - Configurable tool argument error channel (`"jsonrpc"` `-32602` default, or `"tool-error"` SEP-1303)
 * - `toolText` / `toolJson` / `toolError` result builders with post-serialization `structuredContent` check
 *
 * Pure Web Standard — zero node:* or bun:* imports.
 */

import { buildWwwAuthenticateHeader } from "./auth.js";
import { getCanonicalOrigin, jsonResponse, readBoundedBytes, withSecurityHeaders } from "./http.js";

export const MCP_PROTOCOL_VERSION = "2025-11-25";

/**
 * Supported non-batching Streamable-HTTP MCP protocol revisions.
 * (`2025-03-26` is intentionally omitted because this stateless handler does not accept JSON-RPC batches.)
 */
export const SUPPORTED_MCP_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18"] as const;

const SUPPORTED_VERSION_SET = new Set<string>(SUPPORTED_MCP_PROTOCOL_VERSIONS);
const TOOL_NAME_RE = /^[A-Za-z0-9._-]{1,128}$/u;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
const MAX_SCHEMA_DEPTH = 32;

const ALLOWED_SCHEMA_KEYWORDS = new Set([
  // Enforced validation keywords
  "type",
  "enum",
  "minimum",
  "maximum",
  "exclusiveMinimum",
  "exclusiveMaximum",
  "minLength",
  "maxLength",
  "minItems",
  "maxItems",
  "items",
  "properties",
  "required",
  "additionalProperties",
  // Non-validating annotation/metadata keywords
  "$schema",
  "$id",
  "$comment",
  "title",
  "description",
  "default",
  "examples",
  "readOnly",
  "writeOnly",
  "deprecated",
]);

export type JsonSchemaType =
  | "string"
  | "number"
  | "integer"
  | "boolean"
  | "array"
  | "object"
  | "null";

export interface JsonSchema {
  readonly $schema?: string;
  readonly title?: string;
  readonly type?: JsonSchemaType;
  readonly description?: string;
  readonly enum?: readonly (string | number | boolean | null)[];
  readonly minimum?: number;
  readonly maximum?: number;
  readonly exclusiveMinimum?: number;
  readonly exclusiveMaximum?: number;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly minItems?: number;
  readonly maxItems?: number;
  readonly items?: JsonSchema;
  readonly properties?: Readonly<Record<string, JsonSchema>>;
  readonly required?: readonly string[];
  readonly additionalProperties?: boolean | JsonSchema;
}

export interface JsonObjectSchema extends JsonSchema {
  readonly type: "object";
}

export interface McpTextContent {
  readonly type: "text";
  readonly text: string;
}

export interface McpToolResult {
  readonly content: readonly McpTextContent[];
  readonly structuredContent?: Readonly<Record<string, unknown>>;
  readonly isError?: boolean;
}

export interface McpToolAnnotations {
  readonly title?: string;
  readonly readOnlyHint?: boolean;
  readonly destructiveHint?: boolean;
  readonly idempotentHint?: boolean;
  readonly openWorldHint?: boolean;
}

export interface McpToolContext<TAuth = unknown> {
  readonly request: Request;
  readonly origin: string;
  readonly auth: TAuth;
}

export interface McpToolDefinition<TAuth = unknown> {
  readonly name: string;
  readonly title?: string;
  readonly description: string;
  readonly inputSchema: JsonObjectSchema;
  readonly annotations?: McpToolAnnotations;
  readonly handler: (
    args: Record<string, unknown>,
    ctx: McpToolContext<TAuth>,
  ) => Promise<McpToolResult> | McpToolResult;
}

export interface McpServerInfo {
  readonly name: string;
  readonly version: string;
  readonly title?: string;
}

export type McpAuthorizeResult<TAuth = unknown> =
  | boolean
  | {
      readonly ok: true;
      readonly auth?: TAuth;
      readonly [key: string]: unknown;
    }
  | {
      readonly ok: false;
      readonly status?: 401 | 403;
      readonly error?: string;
      readonly wwwAuthenticate?: string;
    };

export interface McpHandlerOptions<TAuth = unknown> {
  readonly serverInfo: McpServerInfo;
  readonly tools: readonly McpToolDefinition<TAuth>[];
  readonly instructions?: string;
  /**
   * Authorizes incoming `/mcp` requests. Required unless `allowUnauthenticated: true`
   * is explicitly set (fail-closed by default).
   */
  readonly authorize?: (
    request: Request,
  ) => Promise<McpAuthorizeResult<TAuth>> | McpAuthorizeResult<TAuth>;
  /** Explicit opt-in to run without an `authorize` callback. Defaults to `false`. */
  readonly allowUnauthenticated?: boolean;
  /** Canonical app URL (`http://` or `https://`) trusted for Origin checks and `ctx.origin`. */
  readonly canonicalAppUrl?: string;
  /**
   * Additional trusted `Origin` values (`http://` or `https://` origins) for the DNS rebinding guard.
   * When neither `canonicalAppUrl` nor `allowedOrigins` is configured, requests bearing an `Origin`
   * header fail closed with HTTP 403 unless `validateOrigin` overrides this behavior.
   */
  readonly allowedOrigins?: readonly string[];
  /** Custom `Origin` validation hook, or `false` to disable Origin checks. */
  readonly validateOrigin?: boolean | ((origin: string, request: Request) => boolean);
  /** Maximum JSON-RPC POST request body size in bytes (default 1 MiB). */
  readonly maxBodyBytes?: number;
  /**
   * How `tools/call` schema validation failures are returned:
   * - `"jsonrpc"` (default): JSON-RPC `-32602 Invalid params` error response
   * - `"tool-error"`: MCP 2025-11-25 SEP-1303 `CallToolResult` with `isError: true`
   */
  readonly validationErrorMode?: "jsonrpc" | "tool-error";
  /** Optional server-side error observer for unexpected tool failures. */
  readonly onError?: (error: unknown, info: { tool: string; request: Request }) => void;
}

interface JsonRpcMessage {
  jsonrpc?: unknown;
  id?: unknown;
  method?: unknown;
  params?: unknown;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

// Intentionally omits the /u flag to match UTF-16 surrogate pairs at the code-unit level:
// avoids per-character JS string iteration by skipping flat 1-byte Latin-1 strings on V8/workerd
// and using native regex scanning on BMP/JSC strings before surrogate-pair subtraction.
const SURROGATE_PAIR_RE = /[\uD800-\uDBFF][\uDC00-\uDFFF]/;
const RESET_REGEXP_STATICS_RE = /(?:)/;

function codePointLength(str: string): number {
  const match = SURROGATE_PAIR_RE.exec(str);
  if (match === null) return str.length;
  const firstIndex = match.index;
  // Clear legacy RegExp.input so large matched strings are not retained across calls.
  RESET_REGEXP_STATICS_RE.test("");
  let pairs = 1;
  for (let i = firstIndex + 2; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        pairs++;
        i++;
      }
    }
  }
  return str.length - pairs;
}

function formatPath(path: string, key: string): string {
  return path ? `${path}.${key}` : key;
}

/**
 * Validates that a registered tool schema only uses keywords enforced by this
 * runtime validator (plus standard annotation keywords), failing fast instead
 * of silently ignoring unsupported JSON Schema 2020-12 constructs like `oneOf`/`$ref`.
 */
export function assertSupportedJsonSchema(schema: unknown, path = "inputSchema", depth = 0): void {
  if (depth > MAX_SCHEMA_DEPTH) {
    throw new TypeError(`Schema nesting exceeds max depth at "${path}"`);
  }
  if (!isPlainObject(schema)) {
    throw new TypeError(`Schema at "${path}" must be a plain object`);
  }
  for (const key of Object.keys(schema)) {
    if (!ALLOWED_SCHEMA_KEYWORDS.has(key)) {
      throw new TypeError(
        `Unsupported JSON Schema keyword "${key}" at "${path}"; supported validation keywords: type, enum, minimum, maximum, exclusiveMinimum, exclusiveMaximum, minLength, maxLength, minItems, maxItems, items, properties, required, additionalProperties`,
      );
    }
  }
  if (Object.hasOwn(schema, "items") && schema.items !== undefined) {
    assertSupportedJsonSchema(schema.items, `${path}.items`, depth + 1);
  }
  if (Object.hasOwn(schema, "properties") && schema.properties !== undefined) {
    if (!isPlainObject(schema.properties)) {
      throw new TypeError(`Schema "${path}.properties" must be a plain object`);
    }
    for (const [propKey, propSchema] of Object.entries(schema.properties)) {
      assertSupportedJsonSchema(propSchema, `${path}.properties.${propKey}`, depth + 1);
    }
  }
  if (
    Object.hasOwn(schema, "additionalProperties") &&
    typeof schema.additionalProperties !== "boolean" &&
    schema.additionalProperties !== undefined
  ) {
    assertSupportedJsonSchema(
      schema.additionalProperties,
      `${path}.additionalProperties`,
      depth + 1,
    );
  }
}

/**
 * Lightweight recursive runtime JSON Schema validator for MCP tool arguments.
 * Uses `Object.hasOwn` to avoid prototype-chain lookup bypasses.
 * Returns `null` when valid, or a human-readable validation error string.
 */
export function validateJsonSchema(
  value: unknown,
  schema: JsonSchema,
  path = "",
  depth = 0,
): string | null {
  if (depth > MAX_SCHEMA_DEPTH) {
    return `Validation depth exceeded at "${path || "<root>"}"`;
  }

  const label = path ? `"${path}"` : "value";

  if (schema.type !== undefined) {
    switch (schema.type) {
      case "null":
        if (value !== null) return `${label} must be null`;
        break;
      case "string":
        if (typeof value !== "string") return `${label} must be a string`;
        break;
      case "boolean":
        if (typeof value !== "boolean") return `${label} must be a boolean`;
        break;
      case "integer":
        if (typeof value !== "number" || !Number.isInteger(value)) {
          return `${label} must be an integer`;
        }
        break;
      case "number":
        if (typeof value !== "number" || !Number.isFinite(value)) {
          return `${label} must be a finite number`;
        }
        break;
      case "array":
        if (!Array.isArray(value)) return `${label} must be an array`;
        break;
      case "object":
        if (!isPlainObject(value)) return `${label} must be an object`;
        break;
    }
  }

  if (schema.enum !== undefined) {
    if (!schema.enum.some((allowed) => Object.is(allowed, value) || allowed === value)) {
      return `${label} must be one of: ${schema.enum.map((v) => JSON.stringify(v)).join(", ")}`;
    }
  }

  if (typeof value === "string") {
    // Every JS string iteration element occupies 1 or 2 UTF-16 code units, so:
    // Math.ceil(value.length / 2) <= codePointLength(value) <= value.length.
    // Evaluate minLength before reading maxLength to preserve minLength-first check order.
    const utf16Len = value.length;
    const minBound = Math.ceil(utf16Len / 2);
    let cachedLen: number | undefined;

    const minLen = schema.minLength;
    if (minLen !== undefined) {
      if (utf16Len < minLen) {
        return `${label} must have length >= ${minLen}`;
      }
      if (!(minBound >= minLen)) {
        cachedLen = codePointLength(value);
        if (cachedLen < minLen) {
          return `${label} must have length >= ${minLen}`;
        }
      }
    }

    const maxLen = schema.maxLength;
    if (maxLen !== undefined && !(utf16Len <= maxLen)) {
      if (minBound > maxLen) {
        return `${label} must have length <= ${maxLen}`;
      }
      const len = cachedLen ?? codePointLength(value);
      if (len > maxLen) {
        return `${label} must have length <= ${maxLen}`;
      }
    }
  }

  if (typeof value === "number" && Number.isFinite(value)) {
    if (schema.minimum !== undefined && value < schema.minimum) {
      return `${label} must be >= ${schema.minimum}`;
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      return `${label} must be <= ${schema.maximum}`;
    }
    if (schema.exclusiveMinimum !== undefined && value <= schema.exclusiveMinimum) {
      return `${label} must be > ${schema.exclusiveMinimum}`;
    }
    if (schema.exclusiveMaximum !== undefined && value >= schema.exclusiveMaximum) {
      return `${label} must be < ${schema.exclusiveMaximum}`;
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      return `${label} must have at least ${schema.minItems} item(s)`;
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      return `${label} must have at most ${schema.maxItems} item(s)`;
    }
    if (schema.items) {
      for (let i = 0; i < value.length; i++) {
        const itemPath = path ? `${path}[${i}]` : `[${i}]`;
        const err = validateJsonSchema(value[i], schema.items, itemPath, depth + 1);
        if (err) return err;
      }
    }
  }

  if (isPlainObject(value)) {
    const props = schema.properties ?? {};

    if (schema.required) {
      for (const reqKey of schema.required) {
        if (!Object.hasOwn(value, reqKey) || value[reqKey] === undefined) {
          return `Missing required argument "${formatPath(path, reqKey)}"`;
        }
      }
    }

    for (const [key, propValue] of Object.entries(value)) {
      if (propValue === undefined) continue;
      if (Object.hasOwn(props, key)) {
        const propSchema = props[key]!;
        const err = validateJsonSchema(propValue, propSchema, formatPath(path, key), depth + 1);
        if (err) return err;
      } else if (schema.additionalProperties === false) {
        return `Unexpected argument "${formatPath(path, key)}"`;
      } else if (isPlainObject(schema.additionalProperties)) {
        const err = validateJsonSchema(
          propValue,
          schema.additionalProperties as JsonSchema,
          formatPath(path, key),
          depth + 1,
        );
        if (err) return err;
      }
    }
  }

  return null;
}

/**
 * Validates MCP `tools/call` arguments against a tool's `JsonObjectSchema`.
 */
export function validateToolArguments(
  args: Record<string, unknown>,
  schema: JsonObjectSchema,
): string | null {
  return validateJsonSchema(args, schema);
}

/**
 * Builds a plain-text MCP `CallToolResult`.
 */
export function toolText(text: string): McpToolResult {
  return {
    content: [{ type: "text", text }],
  };
}

/**
 * Builds a structured JSON MCP `CallToolResult`.
 * Serializes once and attaches `structuredContent` ONLY when the serialized JSON value
 * is a plain JSON object (correctly handling objects whose `toJSON()` yields an array or primitive).
 */
export function toolJson<T>(data: T): McpToolResult {
  const serialized = JSON.stringify(data, null, 2);
  if (serialized === undefined) {
    throw new TypeError("toolJson data must be JSON-serializable");
  }
  const reparsed: unknown = JSON.parse(serialized);
  if (isPlainObject(reparsed)) {
    return {
      content: [{ type: "text", text: serialized }],
      structuredContent: reparsed,
    };
  }
  return {
    content: [{ type: "text", text: serialized }],
  };
}

/**
 * Builds an MCP tool execution error (`isError: true`).
 */
export function toolError(message: string): McpToolResult {
  return {
    content: [{ type: "text", text: message }],
    isError: true,
  };
}

function parseMediaType(contentType: string | null): string {
  if (!contentType) return "";
  const semi = contentType.indexOf(";");
  return (semi >= 0 ? contentType.slice(0, semi) : contentType).trim().toLowerCase();
}

function isValidRpcId(id: unknown): id is string | number {
  return typeof id === "string" || (typeof id === "number" && Number.isSafeInteger(id));
}

function mcpJsonResponse(body: unknown, protocolVersion: string, status = 200): Response {
  return jsonResponse(body, status, {
    "MCP-Protocol-Version": protocolVersion,
  });
}

function jsonRpcError(
  id: string | number | undefined,
  code: number,
  message: string,
  protocolVersion: string,
  status = 200,
): Response {
  const payload: Record<string, unknown> = {
    jsonrpc: "2.0",
    ...(id !== undefined ? { id } : {}),
    error: { code, message },
  };
  return mcpJsonResponse(payload, protocolVersion, status);
}

function parseTrustedOrigin(raw: string, optionName: string, allowPath: boolean): string {
  if (typeof raw !== "string") {
    throw new TypeError(`${optionName} must be a valid http:// or https:// URL`);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new TypeError(`${optionName} must be a valid http:// or https:// URL`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new TypeError(`${optionName} must be a valid http:// or https:// URL`);
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.origin === "null") {
    throw new TypeError(`${optionName} must use http:// or https:// protocol`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new TypeError(`${optionName} must not include credentials`);
  }
  if (
    !allowPath &&
    (parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      trimmed.includes("?") ||
      trimmed.includes("#"))
  ) {
    throw new TypeError(`${optionName} entries must be origins without path, query, or hash`);
  }
  return parsed.origin;
}

/**
 * Creates a stateless Streamable-HTTP MCP (2025-11-25) request handler.
 */
export function createMcpHandler<TAuth = unknown>(
  options: McpHandlerOptions<TAuth>,
): (request: Request) => Promise<Response> {
  if (
    !options.serverInfo ||
    typeof options.serverInfo.name !== "string" ||
    options.serverInfo.name.trim() === "" ||
    typeof options.serverInfo.version !== "string" ||
    options.serverInfo.version.trim() === ""
  ) {
    throw new TypeError(
      "createMcpHandler requires non-empty serverInfo.name and serverInfo.version",
    );
  }

  if (!options.authorize && options.allowUnauthenticated !== true) {
    throw new TypeError(
      "createMcpHandler requires an authorize callback unless allowUnauthenticated is explicitly true",
    );
  }

  const maxBodyBytes = options.maxBodyBytes ?? 1024 * 1024;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new RangeError("maxBodyBytes must be a positive safe integer");
  }

  const validationErrorMode = options.validationErrorMode ?? "jsonrpc";
  const toolMap = new Map<string, McpToolDefinition<TAuth>>();
  for (const tool of options.tools) {
    if (typeof tool.name !== "string" || !TOOL_NAME_RE.test(tool.name)) {
      throw new TypeError(
        `Invalid MCP tool name "${String(tool.name)}": expected 1..128 ASCII characters matching [A-Za-z0-9._-]`,
      );
    }
    if (toolMap.has(tool.name)) {
      throw new TypeError(`Duplicate MCP tool name "${tool.name}"`);
    }
    if (!tool.inputSchema || tool.inputSchema.type !== "object") {
      throw new TypeError(`MCP tool "${tool.name}" inputSchema must have type: "object"`);
    }
    assertSupportedJsonSchema(tool.inputSchema, `${tool.name}.inputSchema`);
    toolMap.set(tool.name, tool);
  }

  const pinnedCanonicalOrigin =
    options.canonicalAppUrl !== undefined
      ? parseTrustedOrigin(options.canonicalAppUrl, "canonicalAppUrl", true)
      : undefined;

  const trustedOriginSet = new Set<string>();
  if (pinnedCanonicalOrigin !== undefined) {
    trustedOriginSet.add(pinnedCanonicalOrigin);
  }
  if (options.allowedOrigins !== undefined) {
    if (!Array.isArray(options.allowedOrigins)) {
      throw new TypeError("allowedOrigins must be an array of http:// or https:// origins");
    }
    for (const origin of options.allowedOrigins) {
      trustedOriginSet.add(parseTrustedOrigin(origin, "allowedOrigins", false));
    }
  }

  return async function handleMcpRequest(request: Request): Promise<Response> {
    // 1. DNS rebinding protection via strict Origin header allowlist validation
    const originHeader = request.headers.get("Origin");
    if (originHeader !== null && options.validateOrigin !== false) {
      const originAllowed =
        typeof options.validateOrigin === "function"
          ? options.validateOrigin(originHeader, request)
          : trustedOriginSet.has(originHeader);
      if (!originAllowed) {
        return jsonResponse({ error: "Cross-origin MCP request rejected" }, 403, {
          "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        });
      }
    }

    // 2. Authorization (fail-closed)
    let authContext: TAuth = undefined as TAuth;
    if (options.authorize) {
      const authResult = await options.authorize(request);
      if (authResult === false) {
        return jsonResponse({ error: "Unauthorized: valid Bearer token required" }, 401, {
          "WWW-Authenticate": buildWwwAuthenticateHeader({ realm: "mcp" }),
          "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        });
      }
      if (typeof authResult === "object" && authResult !== null) {
        if (!authResult.ok) {
          const status = authResult.status ?? 401;
          const headers: Record<string, string> = {
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
          };
          if (status === 401) {
            headers["WWW-Authenticate"] =
              authResult.wwwAuthenticate ?? buildWwwAuthenticateHeader({ realm: "mcp" });
          }
          return jsonResponse(
            { error: authResult.error ?? "Unauthorized: valid Bearer token required" },
            status,
            headers,
          );
        }
        authContext = ("auth" in authResult ? authResult.auth : authResult) as TAuth;
      }
    }

    // 3. Validate MCP-Protocol-Version header when present
    const rawVersionHeader = request.headers.get("MCP-Protocol-Version");
    let activeVersion: string = MCP_PROTOCOL_VERSION;
    if (rawVersionHeader !== null) {
      const supplied = rawVersionHeader.trim();
      if (!supplied || !SUPPORTED_VERSION_SET.has(supplied)) {
        return jsonResponse(
          {
            error: `Unsupported MCP-Protocol-Version "${supplied}". Supported: ${SUPPORTED_MCP_PROTOCOL_VERSIONS.join(", ")}`,
          },
          400,
          { "MCP-Protocol-Version": MCP_PROTOCOL_VERSION },
        );
      }
      activeVersion = supplied;
    }

    // 4. Stateless DELETE session termination & HTTP method validation
    if (request.method === "DELETE") {
      return withSecurityHeaders(
        new Response(null, {
          status: 204,
          headers: {
            "MCP-Protocol-Version": activeVersion,
            "Cache-Control": "no-store",
          },
        }),
      );
    }

    if (request.method !== "POST") {
      return jsonResponse(
        { error: "Method Not Allowed: use POST for Streamable-HTTP MCP JSON-RPC" },
        405,
        {
          Allow: "POST, DELETE",
          "MCP-Protocol-Version": activeVersion,
        },
      );
    }

    // 5. Content-Type & bounded streaming body read
    if (parseMediaType(request.headers.get("Content-Type")) !== "application/json") {
      return jsonRpcError(
        undefined,
        -32600,
        "Content-Type must be application/json",
        activeVersion,
        415,
      );
    }

    const bounded = await readBoundedBytes(request, maxBodyBytes);
    if (!bounded.ok) {
      return jsonRpcError(undefined, -32600, bounded.error, activeVersion, bounded.status);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(utf8Decoder.decode(bounded.bytes));
    } catch {
      return jsonRpcError(undefined, -32700, "Parse error: invalid JSON", activeVersion, 400);
    }

    if (!isPlainObject(parsed)) {
      return jsonRpcError(
        undefined,
        -32600,
        "Invalid Request: expected a single JSON-RPC 2.0 object",
        activeVersion,
        400,
      );
    }

    const rpc = parsed as JsonRpcMessage;
    if (
      rpc.jsonrpc !== "2.0" ||
      typeof rpc.method !== "string" ||
      rpc.method.length === 0 ||
      rpc.method !== rpc.method.trim()
    ) {
      return jsonRpcError(
        undefined,
        -32600,
        "Invalid Request: expected jsonrpc 2.0 with non-empty method",
        activeVersion,
        400,
      );
    }

    const hasId = Object.hasOwn(rpc, "id");
    if (hasId && !isValidRpcId(rpc.id)) {
      return jsonRpcError(
        undefined,
        -32600,
        "Invalid Request: id must be a string or safe integer (not null or fractional)",
        activeVersion,
        400,
      );
    }

    const isNotificationMethod = rpc.method.startsWith("notifications/");
    if (isNotificationMethod && hasId) {
      return jsonRpcError(
        rpc.id as string | number,
        -32600,
        "Invalid Request: notification methods must not include an id",
        activeVersion,
        400,
      );
    }

    const hasParams = Object.hasOwn(rpc, "params") && rpc.params !== undefined;
    if (hasParams && !isPlainObject(rpc.params)) {
      return jsonRpcError(
        hasId ? (rpc.id as string | number) : undefined,
        -32602,
        "Invalid params: expected JSON object",
        activeVersion,
        hasId ? 200 : 400,
      );
    }

    // Notifications (no id) return 202 Accepted with an empty body
    if (!hasId) {
      return withSecurityHeaders(
        new Response(null, {
          status: 202,
          headers: {
            "MCP-Protocol-Version": activeVersion,
            "Cache-Control": "no-store",
          },
        }),
      );
    }

    const id = rpc.id as string | number;
    const params = (rpc.params ?? {}) as Record<string, unknown>;

    if (rpc.method === "initialize") {
      if (params.protocolVersion !== undefined && typeof params.protocolVersion !== "string") {
        return jsonRpcError(
          id,
          -32602,
          "Invalid params: protocolVersion must be a string",
          activeVersion,
        );
      }
      if (params.capabilities !== undefined && !isPlainObject(params.capabilities)) {
        return jsonRpcError(
          id,
          -32602,
          "Invalid params: capabilities must be an object",
          activeVersion,
        );
      }
      if (params.clientInfo !== undefined) {
        if (
          !isPlainObject(params.clientInfo) ||
          typeof params.clientInfo.name !== "string" ||
          typeof params.clientInfo.version !== "string"
        ) {
          return jsonRpcError(
            id,
            -32602,
            "Invalid params: clientInfo must be { name: string, version: string }",
            activeVersion,
          );
        }
      }
      const requested = typeof params.protocolVersion === "string" ? params.protocolVersion : "";
      const negotiated = SUPPORTED_VERSION_SET.has(requested) ? requested : MCP_PROTOCOL_VERSION;
      return mcpJsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: negotiated,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo: {
              name: options.serverInfo.name,
              version: options.serverInfo.version,
              ...(options.serverInfo.title ? { title: options.serverInfo.title } : {}),
            },
            ...(options.instructions ? { instructions: options.instructions } : {}),
          },
        },
        negotiated,
      );
    }

    if (rpc.method === "ping") {
      return mcpJsonResponse({ jsonrpc: "2.0", id, result: {} }, activeVersion);
    }

    if (rpc.method === "tools/list") {
      return mcpJsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: {
            tools: options.tools.map((t) => ({
              name: t.name,
              ...(t.title ? { title: t.title } : {}),
              description: t.description,
              inputSchema: t.inputSchema,
              ...(t.annotations ? { annotations: t.annotations } : {}),
            })),
          },
        },
        activeVersion,
      );
    }

    if (rpc.method === "tools/call") {
      if (typeof params.name !== "string" || params.name.trim() === "") {
        return jsonRpcError(
          id,
          -32602,
          "Invalid params: expected { name: string, arguments?: object }",
          activeVersion,
        );
      }

      const tool = toolMap.get(params.name);
      if (!tool) {
        return jsonRpcError(id, -32602, `Unknown tool: ${params.name}`, activeVersion);
      }

      const rawArgs = Object.hasOwn(params, "arguments") ? params.arguments : undefined;
      if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
        return jsonRpcError(
          id,
          -32602,
          "Invalid params: tool arguments must be a JSON object",
          activeVersion,
        );
      }

      const args = (rawArgs ?? {}) as Record<string, unknown>;
      const validationError = validateToolArguments(args, tool.inputSchema);
      if (validationError) {
        if (validationErrorMode === "tool-error") {
          return mcpJsonResponse(
            { jsonrpc: "2.0", id, result: toolError(`Invalid tool arguments: ${validationError}`) },
            activeVersion,
          );
        }
        return jsonRpcError(
          id,
          -32602,
          `Invalid tool arguments: ${validationError}`,
          activeVersion,
        );
      }

      try {
        const result = await tool.handler(args, {
          request,
          origin: pinnedCanonicalOrigin ?? getCanonicalOrigin(request),
          auth: authContext,
        });
        return mcpJsonResponse({ jsonrpc: "2.0", id, result }, activeVersion);
      } catch (err) {
        options.onError?.(err, { tool: tool.name, request });
        const message = err instanceof Error ? err.message : "Tool execution failed";
        return mcpJsonResponse({ jsonrpc: "2.0", id, result: toolError(message) }, activeVersion);
      }
    }

    return jsonRpcError(id, -32601, `Method not found: ${rpc.method}`, activeVersion);
  };
}
