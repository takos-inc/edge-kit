# `@takos-inc/edge-kit`

Zero-dependency, pure Web Standard TypeScript SDK for building **Takoform Edge 1.0.0**, **Takosumi v2.6**, and **Streamable-HTTP MCP (`2025-11-25`)** applications.

Every runtime module uses only standard Web APIs (`Request`, `Response`, `Headers`, `URL`, `crypto.subtle`, `ReadableStream`, `TextEncoder`/`TextDecoder`) with **zero `node:*` or `bun:*` imports**, bundling cleanly for Takoform Edge, Cloudflare Workers, Deno, and Bun.

## Installation

```bash
bun add @takos-inc/edge-kit
```

## Subpath Exports

| Import Path | Contents |
| --- | --- |
| `@takos-inc/edge-kit` | Barrel re-export of all pure Web Standard runtime modules (`sqlite`, `bucket`, `auth`, `mcp`, `http`). |
| `@takos-inc/edge-kit/sqlite` | `createEdgeSqliteClient`, `EdgeSqliteClient`, `normalizeEdgeSqlValue`, `encodeSqlBlob`, `decodeSqlBlob`, `hasReturningClause`, `EdgeSqlError`, `EdgeSqlPostCommitError`. |
| `@takos-inc/edge-kit/bucket` | `createEdgeBucketClient`, `EdgeBucketClient`, `EdgeBucketError`, `EDGE_BUCKET_LIMITS`. |
| `@takos-inc/edge-kit/auth` | `timingSafeEqual`, `extractBearerToken`, `verifyTakosumiInterfaceToken`, `createInterfaceTokenCache`, `buildOAuthProtectedResourceMetadata`, `createProtectedResourceMetadataResponse`, `buildWwwAuthenticateHeader`, `authenticateRequest`. |
| `@takos-inc/edge-kit/mcp` | `createMcpHandler`, `assertSupportedJsonSchema`, `validateJsonSchema`, `validateToolArguments`, `toolText`, `toolJson`, `toolError`, `MCP_PROTOCOL_VERSION`. |
| `@takos-inc/edge-kit/http` | `withSecurityHeaders`, `readBoundedBytes`, `readBoundedJson`, `safeDecodePathParam`, `jsonResponse`, `problemResponse`, `getCanonicalOrigin`. |
| `@takos-inc/edge-kit/testing` | Strict conformance mocks: `createMockEdgeSqlite`, `createMockD1Database`, `createMockEdgeBucket`, `createMockR2Bucket`, `createMockInterfaceOAuthFetch`. |

## Quickstart: Edge Worker + SQLiteDatabase/1.0.0 + Streamable-HTTP MCP

```ts
import {
  authenticateRequest,
  createEdgeSqliteClient,
  createInterfaceTokenCache,
  createMcpHandler,
  createProtectedResourceMetadataResponse,
  getCanonicalOrigin,
  jsonResponse,
  problemResponse,
  safeDecodePathParam,
  toolJson,
  type AnySqliteBinding,
} from "@takos-inc/edge-kit";

interface Env {
  DB: AnySqliteBinding;
  APP_URL?: string;
  APP_WORKSPACE_ID?: string;
  APP_CAPSULE_ID?: string;
  OIDC_ISSUER_URL?: string;
  MCP_AUTH_TOKEN?: string;
}

const tokenCache = createInterfaceTokenCache({ ttlMs: 30_000, maxEntries: 256 });

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const origin = getCanonicalOrigin(request, env.APP_URL);
    const db = createEdgeSqliteClient(env.DB);

    // RFC 9728 Protected Resource Metadata for MCP OAuth discovery
    if (
      request.method === "GET" &&
      (url.pathname === "/.well-known/oauth-protected-resource" ||
        url.pathname === "/.well-known/oauth-protected-resource/mcp")
    ) {
      if (!env.OIDC_ISSUER_URL) {
        return problemResponse({ status: 404, title: "OAuth issuer not configured" });
      }
      return createProtectedResourceMetadataResponse({
        resource: `${origin}/mcp`,
        authorizationServers: [env.OIDC_ISSUER_URL],
        scopesSupported: ["mcp.invoke"],
      });
    }

    // Streamable-HTTP MCP endpoint (2025-11-25)
    if (url.pathname === "/mcp") {
      const handleMcp = createMcpHandler({
        serverInfo: { name: "notes-edge", version: "0.1.0" },
        ...(env.APP_URL ? { canonicalAppUrl: env.APP_URL } : {}),
        authorize: (req) =>
          authenticateRequest(req, {
            ...(env.MCP_AUTH_TOKEN ? { staticToken: env.MCP_AUTH_TOKEN } : {}),
            ...(env.OIDC_ISSUER_URL && env.APP_WORKSPACE_ID && env.APP_CAPSULE_ID
              ? {
                  interfaceOAuth: {
                    issuerUrl: env.OIDC_ISSUER_URL,
                    expectedAudience: `${origin}/mcp`,
                    workspaceId: env.APP_WORKSPACE_ID,
                    capsuleId: env.APP_CAPSULE_ID,
                    requiredScope: "mcp.invoke",
                    cache: tokenCache,
                  },
                }
              : {}),
            ...(env.OIDC_ISSUER_URL
              ? { resourceMetadataUrl: `${origin}/.well-known/oauth-protected-resource` }
              : {}),
          }),
        tools: [
          {
            name: "create_note",
            description: "Insert a note and return its persisted record.",
            inputSchema: {
              type: "object",
              additionalProperties: false,
              required: ["id", "title"],
              properties: {
                id: { type: "string", minLength: 1, maxLength: 128 },
                title: { type: "string", minLength: 1, maxLength: 200 },
              },
            },
            handler: async (args) => {
              // Always route RETURNING writes through execute() — Edge query() is rollback-only!
              const res = await db.execute<{ id: string; title: string }>(
                "INSERT INTO notes (id, title) VALUES (?1, ?2) RETURNING id, title",
                [args.id as string, args.title as string],
              );
              return toolJson({ note: res.rows[0] ?? null });
            },
          },
        ],
      });
      return handleMcp(request);
    }

    // Safe path parameter decoding + RFC 9457 Problem Details
    if (request.method === "GET" && url.pathname.startsWith("/api/notes/")) {
      const decoded = safeDecodePathParam(url.pathname.slice("/api/notes/".length));
      if (!decoded.ok) {
        return problemResponse({
          status: 400,
          title: "Bad Request",
          detail: decoded.error,
        });
      }
      const note = await db.queryFirst("SELECT id, title FROM notes WHERE id = ?1", [
        decoded.value,
      ]);
      if (!note) {
        return problemResponse({ status: 404, title: "Not Found" });
      }
      return jsonResponse({ note });
    }

    return problemResponse({ status: 404, title: "Not Found" });
  },
};
```

## Conformance Testing (`@takos-inc/edge-kit/testing`)

Test your Worker against strict Takoform Edge 1.0.0 semantics (no `prepare()`, rollback-only `query()`, 100-statement transaction cap, closed `ObjectBucket` options, conditional `ifMatch`/`ifNoneMatch`, and Takosumi `/oauth/userinfo`) without deploying:

```ts
import { describe, expect, test } from "bun:test";
import { createEdgeBucketClient, createEdgeSqliteClient } from "@takos-inc/edge-kit";
import {
  createMockEdgeBucket,
  createMockEdgeSqlite,
  createMockInterfaceOAuthFetch,
} from "@takos-inc/edge-kit/testing";

describe("edge conformance", () => {
  test("persists SQLite RETURNING writes and conditional ObjectBucket writes", async () => {
    const sqlite = await createMockEdgeSqlite({
      schemaSql: "CREATE TABLE items (id TEXT PRIMARY KEY, name TEXT NOT NULL);",
    });
    const bucketMock = createMockEdgeBucket();
    const oauthMock = createMockInterfaceOAuthFetch({
      issuerUrl: "https://accounts.takosumi.test",
      tokens: {},
    });

    try {
      const db = createEdgeSqliteClient(sqlite.db);
      const bucket = createEdgeBucketClient(bucketMock.bucket);

      const res = await db.execute<{ id: string }>(
        "INSERT INTO items (id, name) VALUES (?1, ?2) RETURNING id",
        ["item-1", "Widget"],
      );
      expect(res.rows).toEqual([{ id: "item-1" }]);

      const put = await bucket.put("items/item-1.txt", "hello", {
        contentType: "text/plain",
        ifNoneMatch: "*",
      });
      expect(put.size).toBe(5);
      expect(oauthMock.calls).toHaveLength(0);
    } finally {
      sqlite.close();
    }
  });
});
```

## Edge 1.0.0 & Security Guarantees

- **SQLite (`SQLiteDatabase/1.0.0` + Cloudflare D1)**: Strict `EdgeSqlValue` validation (`null`, finite safe numbers with `-0 -> +0`, well-formed UTF-8 strings, canonical RFC 4648 `{ encoding: "base64", data }` BLOBs), D1 `number[]` BLOB normalization, lexer-aware `RETURNING` & CTE handling, and 100-statement transaction caps. On Takoform Edge, output limit/range validation rolls back pre-commit; on Cloudflare D1, post-execution result conversion failures throw `EdgeSqlPostCommitError` (`committed: true`) to signal that the D1 operation may already have committed.
- **ObjectBucket (`ObjectBucket/1.0.0` + Cloudflare R2)**: Exact `ArrayBuffer` slicing for `Uint8Array` views, closed option validation (including mutually exclusive `ifMatch`/`ifNoneMatch`), EOF-counted unknown-length `ReadableStream` forwarding on Edge (and bounded single-put materialization on R2 without Cloudflare-only globals), raw R2 `etag` round-tripping, normalized `list()` default limit (`100`), and unified `precondition_failed` / `range_not_satisfiable` errors.
- **Auth (Workspace-Scoped Takosumi v2.6 Interface OAuth)**: Ephemeral-key HMAC-SHA-256 `timingSafeEqual`, workspace-scoped Takosumi Interface OAuth `taksrv_*` verification via `${issuerUrl}/oauth/userinfo` (`token_use === "interface_oauth"`, exact `aud`, required `scope`, `workspace_id`, `capsule_id`, `interface_id`, `interface_binding_id`, positive integer `interface_resolved_revision`, `redirect: "manual"`, bounded timeout, positive-only cache), RFC 9728 metadata, and fail-closed `authenticateRequest`.
- **MCP (`2025-11-25` & `2025-06-18`)**: Strict `MCP-Protocol-Version` validation & negotiation for non-batching Streamable-HTTP revisions, Origin DNS-rebinding guard, strict JSON-RPC 2.0 parsing (no `id: null`, no fractional IDs, no notification `id`, no batching), streaming bounded body caps, registration-time JSON Schema dialect validation, configurable tool validation error channel (`"jsonrpc"` `-32602` default or `"tool-error"` SEP-1303 `isError: true`), and post-serialization `structuredContent` checking.

## Development

```bash
bun install
bun run check
```

## License

MIT — see [LICENSE](./LICENSE).
