import { afterEach, describe, expect, test } from "bun:test";
import { type AuthenticateRequestResult, authenticateRequest } from "../src/auth.js";
import { createEdgeBucketClient } from "../src/bucket.js";
import {
  MCP_PROTOCOL_VERSION,
  type McpToolDefinition,
  createMcpHandler,
  toolError,
  toolJson,
  toolText,
  validateJsonSchema,
} from "../src/mcp.js";
import { createEdgeSqliteClient } from "../src/sqlite.js";
import {
  createMockEdgeBucket,
  createMockEdgeSqlite,
  createMockInterfaceOAuthFetch,
} from "../src/testing.js";

const cleanups: (() => void)[] = [];

afterEach(() => {
  for (const fn of cleanups) fn();
  cleanups.length = 0;
});

describe("MCP runtime JSON Schema validator & result builders", () => {
  test("validates types, bounds, enums, nested objects/arrays, and prototype keys safely", () => {
    const schema = {
      type: "object" as const,
      additionalProperties: false,
      required: ["title", "toString"],
      properties: {
        title: { type: "string" as const, minLength: 2, maxLength: 5 },
        toString: { type: "string" as const },
        count: { type: "integer" as const, minimum: 1, maximum: 10 },
        ratio: { type: "number" as const, exclusiveMinimum: 0, exclusiveMaximum: 1 },
        mode: { type: "string" as const, enum: ["fast", "safe"] },
        active: { type: "boolean" as const },
        tags: {
          type: "array" as const,
          minItems: 1,
          maxItems: 3,
          items: { type: "string" as const },
        },
        meta: {
          type: "object" as const,
          additionalProperties: false,
          required: ["author"],
          properties: { author: { type: "string" as const } },
        },
      },
    };

    // Prototype property "toString" MUST NOT satisfy required!
    expect(validateJsonSchema({ title: "abc" }, schema)).toContain("toString");

    // Prototype key "constructor" MUST NOT bypass additionalProperties: false!
    expect(
      validateJsonSchema({ title: "abc", toString: "ok", constructor: "evil" }, schema),
    ).toContain("Unexpected argument");

    // Unicode code point length check (2 emoji = 2 code points, passes minLength: 2 & maxLength: 5)
    expect(
      validateJsonSchema(
        {
          title: "🐙🚀",
          toString: "ok",
          count: 5,
          ratio: 0.5,
          mode: "fast",
          active: true,
          tags: ["edge"],
          meta: { author: "takos" },
        },
        schema,
      ),
    ).toBeNull();

    expect(validateJsonSchema({ title: "a", toString: "ok" }, schema)).toContain("length >= 2");
    expect(validateJsonSchema({ title: "123456", toString: "ok" }, schema)).toContain(
      "length <= 5",
    );
    expect(validateJsonSchema({ title: "ok", toString: "ok", count: 1.5 }, schema)).toContain(
      "integer",
    );
    expect(validateJsonSchema({ title: "ok", toString: "ok", count: 0 }, schema)).toContain(">= 1");
    expect(validateJsonSchema({ title: "ok", toString: "ok", ratio: 0 }, schema)).toContain("> 0");
    expect(validateJsonSchema({ title: "ok", toString: "ok", mode: "turbo" }, schema)).toContain(
      "one of",
    );
    expect(validateJsonSchema({ title: "ok", toString: "ok", tags: [] }, schema)).toContain(
      "at least 1",
    );
    expect(validateJsonSchema({ title: "ok", toString: "ok", tags: [123] }, schema)).toContain(
      "tags[0]",
    );
    expect(validateJsonSchema({ title: "ok", toString: "ok", meta: {} }, schema)).toContain(
      "meta.author",
    );
  });

  test("enforces exact Unicode code-point minLength/maxLength across ASCII, BMP, astral pairs, and lone surrogates", () => {
    // Helper verifying exact code-point length by asserting both exact pass and ±1 failure boundaries
    const expectExactLength = (value: string, expectedLen: number) => {
      expect(
        validateJsonSchema(value, {
          type: "string",
          minLength: expectedLen,
          maxLength: expectedLen,
        }),
      ).toBeNull();
      expect(
        validateJsonSchema(value, {
          type: "string",
          minLength: expectedLen + 1,
        }),
      ).toContain(`length >= ${expectedLen + 1}`);
      if (expectedLen > 0) {
        expect(
          validateJsonSchema(value, {
            type: "string",
            maxLength: expectedLen - 1,
          }),
        ).toContain(`length <= ${expectedLen - 1}`);
      }
    };

    // Pure ASCII & empty string
    expectExactLength("", 0);
    expectExactLength("a", 1);
    expectExactLength("hello-world_123+/=", 18);

    // BMP non-ASCII (Japanese, accented Latin, symbols)
    expectExactLength("日本語テスト", 6);
    expectExactLength("café naïve résumé", 17);
    expectExactLength("αβγδε€£¥", 8);

    // Astral / emoji surrogate pairs (2 UTF-16 code units = 1 Unicode scalar)
    expectExactLength("😀", 1);
    expectExactLength("𠮷", 1);
    expectExactLength("𠮷野家", 3);
    expectExactLength("😀a", 2);
    expectExactLength("a😀", 2);
    expectExactLength("😀😀", 2);
    expectExactLength("ASCII+日本語+😀𠮷🚀", 13);

    // Lone high/low surrogates count as 1 unit each (matching JS String iteration semantics)
    expectExactLength("\uD800", 1);
    expectExactLength("\uDBFF", 1);
    expectExactLength("\uDC00", 1);
    expectExactLength("\uDFFF", 1);
    expectExactLength("\uD800\uDC00", 1); // valid surrogate pair (U+10000)
    expectExactLength("\uDC00\uD800", 2); // reversed: two lone surrogates
    expectExactLength("\uD800\uD83D\uDE00", 2); // lone high + valid pair 😀
    expectExactLength("\uD83D\uDE00\uDC00", 2); // valid pair 😀 + lone low
    expectExactLength("\uD800\uD800", 2); // consecutive lone highs
    expectExactLength("\uDC00\uDC00", 2); // consecutive lone lows

    // Boundary edge cases: zero limits, non-finite/negative/fractional bounds, and minLength precedence
    expect(validateJsonSchema("", { type: "string", minLength: 0, maxLength: 0 })).toBeNull();
    expect(validateJsonSchema("😀", { type: "string", minLength: 0, maxLength: 0 })).toContain(
      "length <= 0",
    );
    expect(validateJsonSchema("😀", { type: "string", minLength: 2, maxLength: 5 })).toContain(
      "length >= 2",
    );
    expect(validateJsonSchema("😀😀😀", { type: "string", minLength: 5, maxLength: 2 })).toContain(
      "length >= 5",
    );
    expect(validateJsonSchema("123456", { type: "string", minLength: 5, maxLength: 2 })).toContain(
      "length <= 2",
    );
    expect(validateJsonSchema("any-string", { type: "string" })).toBeNull();

    // Non-finite, negative, and fractional bounds preserve exact JS comparison semantics
    for (const [value, bounds, expectedSubstr] of [
      ["", { minLength: -1, maxLength: Number.POSITIVE_INFINITY }, null],
      ["😀", { minLength: Number.NEGATIVE_INFINITY, maxLength: -1 }, "length <= -1"],
      ["😀", { minLength: Number.POSITIVE_INFINITY }, "length >= Infinity"],
      ["😀", { minLength: Number.NaN, maxLength: Number.NaN }, null],
      ["😀", { minLength: 1.5 }, "length >= 1.5"],
      ["😀a", { minLength: 1.5, maxLength: 2.5 }, null],
      ["😀ab", { maxLength: 2.5 }, "length <= 2.5"],
      ["😀", { minLength: 1.5, maxLength: 0.5 }, "length >= 1.5"],
    ] as const) {
      const err = validateJsonSchema(value, { type: "string", ...bounds });
      if (expectedSubstr === null) {
        expect(err).toBeNull();
      } else {
        expect(err).toContain(expectedSubstr);
      }
    }

    // Accessor order: maxLength getter MUST NOT be evaluated when minLength already fails
    let maxGetterCalled = false;
    const accessorSchema = {
      type: "string" as const,
      minLength: 5,
      get maxLength(): number {
        maxGetterCalled = true;
        return 10;
      },
    };
    expect(validateJsonSchema("abc", accessorSchema)).toContain("length >= 5");
    expect(maxGetterCalled).toBe(false);
    expect(validateJsonSchema("😀😀", accessorSchema)).toContain("length >= 5");
    expect(maxGetterCalled).toBe(false);
  });

  test("validates 10 MiB base64 strings accurately without retaining large inputs in RegExp.input", () => {
    const chunk = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const tenMiB = 10 * 1024 * 1024;
    const base64TenMiB = chunk.repeat(Math.ceil(tenMiB / chunk.length)).slice(0, tenMiB);
    expect(base64TenMiB.length).toBe(tenMiB);

    // Realistic upload bounds & unbounded strings (UTF-16 length fast-path)
    expect(
      validateJsonSchema(base64TenMiB, { type: "string", minLength: 1, maxLength: 14_000_000 }),
    ).toBeNull();
    expect(validateJsonSchema(base64TenMiB, { type: "string" })).toBeNull();

    // Exact boundary forcing codePointLength() scan on 10 MiB ASCII base64
    expect(
      validateJsonSchema(base64TenMiB, {
        type: "string",
        minLength: tenMiB,
        maxLength: tenMiB,
      }),
    ).toBeNull();
    expect(
      validateJsonSchema(base64TenMiB, {
        type: "string",
        maxLength: tenMiB - 1,
      }),
    ).toContain(`length <= ${tenMiB - 1}`);

    // Surrogate-containing strings MUST NOT be retained in legacy global RegExp.input
    const largeMixed = `${"a".repeat(100_000)}😀`;
    expect(
      validateJsonSchema(largeMixed, {
        type: "string",
        minLength: 100_001,
        maxLength: 100_001,
      }),
    ).toBeNull();
    expect(RegExp.input).toBe("");
  });

  test("toolText, toolJson, and toolError conform to MCP 2025-11-25 CallToolResult", () => {
    expect(toolText("hi")).toEqual({ content: [{ type: "text", text: "hi" }] });
    expect(toolError("boom")).toEqual({
      content: [{ type: "text", text: "boom" }],
      isError: true,
    });

    const objRes = toolJson({ ok: true, count: 2 });
    expect(objRes.structuredContent).toEqual({ ok: true, count: 2 });

    // Non-object JSON omits structuredContent per MCP 2025-11-25
    const arrRes = toolJson([1, 2, 3]);
    expect(arrRes.structuredContent).toBeUndefined();
    expect(arrRes.content[0]!.text).toContain("1");

    // Object whose toJSON() serializes to an array or primitive MUST omit structuredContent!
    const customToJson = {
      a: 1,
      toJSON() {
        return [1, 2, 3];
      },
    };
    const toJsonRes = toolJson(customToJson);
    expect(toJsonRes.structuredContent).toBeUndefined();
    expect(JSON.parse(toJsonRes.content[0]!.text)).toEqual([1, 2, 3]);
  });
});

describe("Streamable-HTTP MCP (2025-11-25) handler & end-to-end integration", () => {
  test("fails closed on missing authorize, duplicate/invalid tool names, and unsupported JSON Schema keywords", () => {
    expect(() =>
      createMcpHandler({
        serverInfo: { name: "demo", version: "1.0.0" },
        tools: [],
      }),
    ).toThrow(TypeError);

    const dupTool: McpToolDefinition = {
      name: "echo",
      description: "Echo",
      inputSchema: { type: "object" },
      handler: () => toolText("ok"),
    };
    expect(() =>
      createMcpHandler({
        serverInfo: { name: "demo", version: "1.0.0" },
        tools: [dupTool, dupTool],
        allowUnauthenticated: true,
      }),
    ).toThrow(TypeError);

    // Invalid tool name (spaces / >128 chars) rejected
    expect(() =>
      createMcpHandler({
        serverInfo: { name: "demo", version: "1.0.0" },
        tools: [{ ...dupTool, name: "bad tool name" }],
        allowUnauthenticated: true,
      }),
    ).toThrow(TypeError);

    // Unsupported JSON Schema keywords (e.g. oneOf / $ref) fail fast at registration
    expect(() =>
      createMcpHandler({
        serverInfo: { name: "demo", version: "1.0.0" },
        tools: [
          {
            ...dupTool,
            inputSchema: {
              type: "object",
              properties: { x: { oneOf: [{ type: "string" }] } as never },
            },
          },
        ],
        allowUnauthenticated: true,
      }),
    ).toThrow(TypeError);
  });

  test("enforces protocol version, Origin guard, strict JSON-RPC 2.0, schema errors, and full lifecycle", async () => {
    const errorsObserved: string[] = [];
    const handler = createMcpHandler<AuthenticateRequestResult>({
      serverInfo: { name: "edge-kit-test", version: "0.1.0" },
      instructions: "Test MCP server",
      maxBodyBytes: 2048,
      authorize: (req) =>
        authenticateRequest(req, {
          staticToken: "mcp-secret-xyz",
          resourceMetadataUrl: "https://app.example.com/.well-known/oauth-protected-resource",
        }),
      onError: (err, info) => {
        errorsObserved.push(`${info.tool}:${err instanceof Error ? err.message : String(err)}`);
      },
      tools: [
        {
          name: "add",
          description: "Add two integers",
          annotations: { readOnlyHint: true, idempotentHint: true },
          inputSchema: {
            type: "object",
            additionalProperties: false,
            required: ["a", "b"],
            properties: {
              a: { type: "integer" },
              b: { type: "integer" },
            },
          },
          handler: (args, ctx) =>
            toolJson({
              sum: (args.a as number) + (args.b as number),
              origin: ctx.origin,
              subject: ctx.auth.ok ? ctx.auth.subject : "none",
            }),
        },
        {
          name: "explode",
          description: "Throws an error",
          inputSchema: { type: "object" },
          handler: () => {
            throw new Error("boom inside tool");
          },
        },
      ],
    });

    const post = (
      body: string | Record<string, unknown>,
      extraHeaders: Record<string, string> = {},
    ) =>
      handler(
        new Request("https://app.example.com/mcp", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: "Bearer mcp-secret-xyz",
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            ...extraHeaders,
          },
          body: typeof body === "string" ? body : JSON.stringify(body),
        }),
      );

    // 1. Cross-origin DNS rebinding blocked with 403
    const badOrigin = await post(
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { Origin: "https://evil.example" },
    );
    expect(badOrigin.status).toBe(403);

    // 2. Unauthenticated rejected with 401 + RFC 9728 WWW-Authenticate
    const unauth = await handler(
      new Request("https://app.example.com/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
    );
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("WWW-Authenticate")).toContain("resource_metadata=");

    // 3. Unsupported MCP-Protocol-Version -> 400
    const badVer = await post(
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { "MCP-Protocol-Version": "1999-01-01" },
    );
    expect(badVer.status).toBe(400);

    // 4. DELETE -> 204; GET -> 405
    expect(
      (
        await handler(
          new Request("https://app.example.com/mcp", {
            method: "DELETE",
            headers: { Authorization: "Bearer mcp-secret-xyz" },
          }),
        )
      ).status,
    ).toBe(204);
    const getRes = await handler(
      new Request("https://app.example.com/mcp", {
        method: "GET",
        headers: { Authorization: "Bearer mcp-secret-xyz" },
      }),
    );
    expect(getRes.status).toBe(405);
    expect(getRes.headers.get("Allow")).toBe("POST, DELETE");

    // 5. Non-JSON media type (including sneaky parameter) -> 415
    expect(
      (
        await post(
          { jsonrpc: "2.0", id: 1, method: "ping" },
          { "Content-Type": "text/plain; x=application/json" },
        )
      ).status,
    ).toBe(415);

    // 6. Oversized body -> 413
    expect(
      (await post(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", pad: "x".repeat(3000) })))
        .status,
    ).toBe(413);

    // 7. Strict JSON-RPC 2.0 validation (parse error omits id, rejects null & fractional IDs)
    const parseErrRes = await post("{bad");
    expect(parseErrRes.status).toBe(400);
    const parseErrJson = (await parseErrRes.json()) as Record<string, unknown>;
    expect("id" in parseErrJson).toBe(false);

    expect((await post(JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "ping" }]))).status).toBe(
      400,
    );
    expect((await post({ jsonrpc: "2.0", id: null, method: "ping" })).status).toBe(400);
    expect((await post({ jsonrpc: "2.0", id: 1.5, method: "ping" })).status).toBe(400);
    expect(
      (await post({ jsonrpc: "2.0", id: 5, method: "notifications/initialized" })).status,
    ).toBe(400);
    const nonObjParams = (await (
      await post({ jsonrpc: "2.0", id: 6, method: "ping", params: ["nope"] })
    ).json()) as { error: { code: number } };
    expect(nonObjParams.error.code).toBe(-32602);

    // 7b. Unsupported batch-era 2025-03-26 header rejected with 400
    expect(
      (
        await post(
          { jsonrpc: "2.0", id: 1, method: "ping" },
          { "MCP-Protocol-Version": "2025-03-26" },
        )
      ).status,
    ).toBe(400);

    // 7c. Malformed initialize clientInfo rejected with -32602
    const badInit = (await (
      await post({
        jsonrpc: "2.0",
        id: 7,
        method: "initialize",
        params: { clientInfo: { name: 123 } },
      })
    ).json()) as { error: { code: number } };
    expect(badInit.error.code).toBe(-32602);

    // 8. Initialize & protocol version negotiation
    const initOld = await post({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18" },
    });
    expect(initOld.status).toBe(200);
    expect(initOld.headers.get("MCP-Protocol-Version")).toBe("2025-06-18");
    const initOldJson = (await initOld.json()) as {
      result: { protocolVersion: string; serverInfo: { name: string }; instructions: string };
    };
    expect(initOldJson.result.protocolVersion).toBe("2025-06-18");
    expect(initOldJson.result.serverInfo.name).toBe("edge-kit-test");
    expect(initOldJson.result.instructions).toBe("Test MCP server");

    // Unknown requested protocolVersion falls back to latest 2025-11-25
    const initFuture = (await (
      await post({
        jsonrpc: "2.0",
        id: 2,
        method: "initialize",
        params: { protocolVersion: "2099-01-01" },
      })
    ).json()) as { result: { protocolVersion: string } };
    expect(initFuture.result.protocolVersion).toBe("2025-11-25");

    // 9. notifications/initialized -> 202 empty body
    const notif = await post({ jsonrpc: "2.0", method: "notifications/initialized" });
    expect(notif.status).toBe(202);
    expect(await notif.text()).toBe("");

    // 10. ping & tools/list
    expect(await (await post({ jsonrpc: "2.0", id: "p1", method: "ping" })).json()).toEqual({
      jsonrpc: "2.0",
      id: "p1",
      result: {},
    });

    const listJson = (await (
      await post({ jsonrpc: "2.0", id: "l1", method: "tools/list" })
    ).json()) as { result: { tools: { name: string }[] } };
    expect(listJson.result.tools.map((t) => t.name)).toEqual(["add", "explode"]);

    // 11. tools/call schema enforcement -> -32602
    const badArgs = (await (
      await post({
        jsonrpc: "2.0",
        id: "c1",
        method: "tools/call",
        params: { name: "add", arguments: { a: 1, b: "two" } },
      })
    ).json()) as { error: { code: number; message: string } };
    expect(badArgs.error.code).toBe(-32602);
    expect(badArgs.error.message).toContain("integer");

    // 12. tools/call success & thrown error handling
    const addOk = (await (
      await post({
        jsonrpc: "2.0",
        id: "c2",
        method: "tools/call",
        params: { name: "add", arguments: { a: 19, b: 23 } },
      })
    ).json()) as {
      result: { structuredContent: { sum: number; origin: string; subject: string } };
    };
    expect(addOk.result.structuredContent).toEqual({
      sum: 42,
      origin: "https://app.example.com",
      subject: "static-token",
    });

    const explodeRes = (await (
      await post({
        jsonrpc: "2.0",
        id: "c3",
        method: "tools/call",
        params: { name: "explode", arguments: {} },
      })
    ).json()) as { result: { isError: boolean; content: { text: string }[] } };
    expect(explodeRes.result.isError).toBe(true);
    expect(explodeRes.result.content[0]!.text).toBe("boom inside tool");
    expect(errorsObserved).toEqual(["explode:boom inside tool"]);

    // 13. Unknown method -> -32601
    const unknownMethod = (await (
      await post({ jsonrpc: "2.0", id: "u1", method: "resources/read" })
    ).json()) as { error: { code: number } };
    expect(unknownMethod.error.code).toBe(-32601);

    // 14. Optional SEP-1303 `validationErrorMode: "tool-error"` returns isError: true CallToolResult
    const sep1303Handler = createMcpHandler({
      serverInfo: { name: "sep1303", version: "0.1.0" },
      allowUnauthenticated: true,
      validationErrorMode: "tool-error",
      tools: [
        {
          name: "greet",
          description: "Greet someone",
          inputSchema: {
            type: "object",
            required: ["name"],
            properties: { name: { type: "string", minLength: 2 } },
          },
          handler: (a) => toolText(`Hello ${a.name as string}`),
        },
      ],
    });
    const sepRes = (await (
      await sep1303Handler(
        new Request("https://app.example.com/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 99,
            method: "tools/call",
            params: { name: "greet", arguments: { name: "A" } },
          }),
        }),
      )
    ).json()) as { result: { isError: boolean; content: { text: string }[] } };
    expect(sepRes.result.isError).toBe(true);
    expect(sepRes.result.content[0]!.text).toContain("length >= 2");
  });

  test("full Edge stack integration: SQLite + ObjectBucket + Takosumi Interface OAuth + MCP", async () => {
    const sqliteMock = await createMockEdgeSqlite({
      schemaSql: "CREATE TABLE docs (id TEXT PRIMARY KEY, title TEXT NOT NULL);",
    });
    cleanups.push(sqliteMock.close);
    const bucketMock = createMockEdgeBucket();
    const oauthMock = createMockInterfaceOAuthFetch({
      issuerUrl: "https://accounts.takosumi.test",
      tokens: {
        taksrv_agent_token: {
          sub: "usr_alice",
          aud: "https://wiki.example.com/mcp",
          scope: "mcp.invoke",
          takosumi: {
            workspace_id: "ws_team",
            capsule_id: "cap_wiki",
            interface_id: "if_mcp",
            interface_binding_id: "bind_wiki",
            interface_resolved_revision: 2,
          },
        },
      },
    });

    const db = createEdgeSqliteClient(sqliteMock.db);
    const bucket = createEdgeBucketClient(bucketMock.bucket);

    const mcpHandler = createMcpHandler({
      serverInfo: { name: "wiki-mcp", version: "0.1.0" },
      authorize: (req) =>
        authenticateRequest(req, {
          interfaceOAuth: {
            issuerUrl: "https://accounts.takosumi.test",
            expectedAudience: "https://wiki.example.com/mcp",
            workspaceId: "ws_team",
            capsuleId: "cap_wiki",
            fetch: oauthMock.fetch,
          },
        }),
      tools: [
        {
          name: "save_doc",
          description: "Persist document metadata in SQLite and body in ObjectBucket",
          inputSchema: {
            type: "object",
            additionalProperties: false,
            required: ["id", "title", "body"],
            properties: {
              id: { type: "string", minLength: 1 },
              title: { type: "string", minLength: 1 },
              body: { type: "string" },
            },
          },
          handler: async (args) => {
            const id = args.id as string;
            const title = args.title as string;
            const body = args.body as string;
            await bucket.put(`docs/${id}.md`, body, { contentType: "text/markdown" });
            const row = await db.execute<{ id: string; title: string }>(
              "INSERT INTO docs (id, title) VALUES (?1, ?2) RETURNING id, title",
              [id, title],
            );
            return toolJson({ saved: row.rows[0]!, bytes: body.length });
          },
        },
      ],
    });

    const res = await mcpHandler(
      new Request("https://wiki.example.com/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer taksrv_agent_token",
          "MCP-Protocol-Version": "2025-11-25",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "save_doc",
            arguments: { id: "intro", title: "Hello Edge", body: "# Pure Web Standards" },
          },
        }),
      }),
    );

    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      result: { structuredContent: { saved: { id: string; title: string }; bytes: number } };
    };
    expect(json.result.structuredContent.saved).toEqual({ id: "intro", title: "Hello Edge" });
    expect(await bucket.getText("docs/intro.md")).toBe("# Pure Web Standards");
    expect(await db.queryFirst("SELECT title FROM docs WHERE id = ?1", ["intro"])).toEqual({
      title: "Hello Edge",
    });
  });

  test("built dist/ modules share class identity (instanceof EdgeSqlError across /sqlite and /testing)", async () => {
    const distSqlite = await import("../dist/sqlite.js");
    const distTesting = await import("../dist/testing.js");
    const { db, close } = await distTesting.createMockEdgeSqlite();
    cleanups.push(close);

    let caught: unknown;
    try {
      await db.execute("BEGIN");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(distSqlite.EdgeSqlError);
  });
});
