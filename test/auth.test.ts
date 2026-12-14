import { describe, expect, test } from "bun:test";
import {
  authenticateRequest,
  buildOAuthProtectedResourceMetadata,
  buildWwwAuthenticateHeader,
  createInterfaceTokenCache,
  createProtectedResourceMetadataResponse,
  extractBearerToken,
  timingSafeEqual,
  verifyTakosumiInterfaceToken,
} from "../src/auth.js";
import { createMockInterfaceOAuthFetch } from "../src/testing.js";

const ISSUER = "https://accounts.takosumi.test";
const AUDIENCE = "https://notes.example.com/mcp";

function validTokenRecord(overrides: Record<string, unknown> = {}) {
  return {
    token_use: "interface_oauth",
    sub: "usr_owner_01",
    aud: AUDIENCE,
    scope: "mcp.invoke notes.read",
    takosumi: {
      workspace_id: "ws_01",
      capsule_id: "cap_01",
      interface_id: "if_mcp",
      interface_binding_id: "bind_01",
      interface_resolved_revision: 3,
    },
    ...overrides,
  };
}

describe("timingSafeEqual & extractBearerToken", () => {
  test("compares equal, unequal, and different-length strings & byte arrays", async () => {
    expect(await timingSafeEqual("secret-token-123", "secret-token-123")).toBe(true);
    expect(await timingSafeEqual("secret-token-123", "secret-token-124")).toBe(false);
    expect(await timingSafeEqual("short", "much-longer-secret-token")).toBe(false);
    expect(await timingSafeEqual("", "")).toBe(true);
    expect(await timingSafeEqual("日本語🔐", "日本語🔐")).toBe(true);
    expect(await timingSafeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
    expect(await timingSafeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
  });

  test("extracts strict RFC 6750 Bearer tokens and rejects malformed headers", () => {
    const reqWith = (val?: string) =>
      new Request("https://example.com", val ? { headers: { Authorization: val } } : undefined);

    expect(extractBearerToken(reqWith())).toBeNull();
    expect(extractBearerToken(reqWith("Basic dXNlcjpwYXNz"))).toBeNull();
    expect(extractBearerToken(reqWith("Bearer "))).toBeNull();
    expect(extractBearerToken(reqWith("Bearer tok with spaces"))).toBeNull();
    expect(extractBearerToken(reqWith("Bearer my_token_123"))).toBe("my_token_123");
    expect(extractBearerToken(reqWith("bearer   taksrv_abc"))).toBe("taksrv_abc");
  });
});

describe("verifyTakosumiInterfaceToken", () => {
  test("verifies valid opaque taksrv_* token and rejects every claim mismatch", async () => {
    const mock = createMockInterfaceOAuthFetch({
      issuerUrl: ISSUER,
      tokens: {
        taksrv_good: validTokenRecord(),
        taksrv_bad_use: validTokenRecord({ token_use: "access_token" }),
        taksrv_bad_aud: validTokenRecord({ aud: "https://other.example.com/mcp" }),
        taksrv_bad_scope: validTokenRecord({ scope: "openid profile" }),
        taksrv_bad_ws: validTokenRecord({
          takosumi: { ...validTokenRecord().takosumi, workspace_id: "ws_other" },
        }),
        taksrv_bad_cap: validTokenRecord({
          takosumi: { ...validTokenRecord().takosumi, capsule_id: "cap_other" },
        }),
        taksrv_zero_rev: validTokenRecord({
          takosumi: { ...validTokenRecord().takosumi, interface_resolved_revision: 0 },
        }),
        taksrv_float_rev: validTokenRecord({
          takosumi: { ...validTokenRecord().takosumi, interface_resolved_revision: 1.5 },
        }),
        taksrv_expired: validTokenRecord({ exp: Math.floor(Date.now() / 1000) - 10 }),
      },
    });

    const baseOpts = {
      issuerUrl: ISSUER,
      expectedAudience: AUDIENCE,
      workspaceId: "ws_01",
      capsuleId: "cap_01",
      requiredScope: "mcp.invoke",
      fetch: mock.fetch,
    };

    const ok = await verifyTakosumiInterfaceToken({ ...baseOpts, token: "taksrv_good" });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.cached).toBe(false);
      expect(ok.claims.sub).toBe("usr_owner_01");
      expect(ok.claims.takosumi.interface_resolved_revision).toBe(3);
    }

    // Multiple required scopes
    const multiScopeOk = await verifyTakosumiInterfaceToken({
      ...baseOpts,
      requiredScope: ["mcp.invoke", "notes.read"],
      token: "taksrv_good",
    });
    expect(multiScopeOk.ok).toBe(true);

    const multiScopeFail = await verifyTakosumiInterfaceToken({
      ...baseOpts,
      requiredScope: ["mcp.invoke", "admin.write"],
      token: "taksrv_good",
    });
    expect(multiScopeFail.ok).toBe(false);

    // Owner sub enforcement
    expect(
      (
        await verifyTakosumiInterfaceToken({
          ...baseOpts,
          ownerSub: "usr_owner_01",
          token: "taksrv_good",
        })
      ).ok,
    ).toBe(true);
    expect(
      (
        await verifyTakosumiInterfaceToken({
          ...baseOpts,
          ownerSub: "usr_someone_else",
          token: "taksrv_good",
        })
      ).ok,
    ).toBe(false);

    // All invalid claim tokens fail
    for (const badToken of [
      "not_a_taksrv_token",
      "taksrv_",
      "taksrv_unknown",
      "taksrv_bad_use",
      "taksrv_bad_aud",
      "taksrv_bad_scope",
      "taksrv_bad_ws",
      "taksrv_bad_cap",
      "taksrv_zero_rev",
      "taksrv_float_rev",
      "taksrv_expired",
    ]) {
      const res = await verifyTakosumiInterfaceToken({ ...baseOpts, token: badToken });
      expect(res.ok).toBe(false);
    }

    // Rejects insecure http:// non-localhost issuer and URLs with credentials/query
    expect(
      (
        await verifyTakosumiInterfaceToken({
          ...baseOpts,
          issuerUrl: "http://accounts.takosumi.test",
          token: "taksrv_good",
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await verifyTakosumiInterfaceToken({
          ...baseOpts,
          issuerUrl: "https://user:pass@accounts.takosumi.test",
          token: "taksrv_good",
        })
      ).ok,
    ).toBe(false);
  });

  test("enforces bounded fetch timeout and rejects HTTP redirects", async () => {
    const slowMock = createMockInterfaceOAuthFetch({
      issuerUrl: ISSUER,
      tokens: { taksrv_slow: validTokenRecord() },
      delayMs: 200,
    });
    const timedOut = await verifyTakosumiInterfaceToken({
      token: "taksrv_slow",
      issuerUrl: ISSUER,
      expectedAudience: AUDIENCE,
      workspaceId: "ws_01",
      capsuleId: "cap_01",
      timeoutMs: 25,
      fetch: slowMock.fetch,
    });
    expect(timedOut.ok).toBe(false);
    if (!timedOut.ok) expect(timedOut.reason).toContain("timed out");

    const redirectMock = createMockInterfaceOAuthFetch({
      issuerUrl: ISSUER,
      tokens: { taksrv_good: validTokenRecord() },
      statusOverride: 302,
    });
    const redirected = await verifyTakosumiInterfaceToken({
      token: "taksrv_good",
      issuerUrl: ISSUER,
      expectedAudience: AUDIENCE,
      workspaceId: "ws_01",
      capsuleId: "cap_01",
      fetch: redirectMock.fetch,
    });
    expect(redirected.ok).toBe(false);
  });

  test("positive-only TTL cache caches valid tokens, never caches failures, and isolates scopes/audiences", async () => {
    let clock = 1_700_000_000_000;
    const cache = createInterfaceTokenCache({ ttlMs: 10_000, maxEntries: 2 });
    const mock = createMockInterfaceOAuthFetch({
      issuerUrl: ISSUER,
      tokens: {
        taksrv_valid: validTokenRecord(),
      },
    });

    const base = {
      issuerUrl: ISSUER,
      expectedAudience: AUDIENCE,
      workspaceId: "ws_01",
      capsuleId: "cap_01",
      cache,
      fetch: mock.fetch,
      nowMs: () => clock,
    };

    // First call hits network
    const r1 = await verifyTakosumiInterfaceToken({ ...base, token: "taksrv_valid" });
    expect(r1.ok && !r1.cached).toBe(true);
    expect(mock.calls).toHaveLength(1);

    // Second call hits cache (no additional network call)
    const r2 = await verifyTakosumiInterfaceToken({ ...base, token: "taksrv_valid" });
    expect(r2.ok && r2.cached).toBe(true);
    expect(mock.calls).toHaveLength(1);

    // Different audience MUST NOT reuse cached entry
    const diffAud = await verifyTakosumiInterfaceToken({
      ...base,
      expectedAudience: "https://evil.example.com/mcp",
      token: "taksrv_valid",
    });
    expect(diffAud.ok).toBe(false);
    expect(mock.calls).toHaveLength(2);

    // Negative/invalid token MUST NEVER be cached
    const bad1 = await verifyTakosumiInterfaceToken({ ...base, token: "taksrv_invalid" });
    const bad2 = await verifyTakosumiInterfaceToken({ ...base, token: "taksrv_invalid" });
    expect(bad1.ok).toBe(false);
    expect(bad2.ok).toBe(false);
    expect(mock.calls).toHaveLength(4);
    expect(cache.size).toBe(1);

    // Advance past TTL -> cache expires and re-fetches
    clock += 11_000;
    const r3 = await verifyTakosumiInterfaceToken({ ...base, token: "taksrv_valid" });
    expect(r3.ok && !r3.cached).toBe(true);
    expect(mock.calls).toHaveLength(5);
  });
});

describe("RFC 9728 metadata, WWW-Authenticate & authenticateRequest", () => {
  test("builds RFC 9728 metadata and safe WWW-Authenticate headers", async () => {
    const meta = buildOAuthProtectedResourceMetadata({
      resource: AUDIENCE,
      authorizationServers: [`${ISSUER}/`],
    });
    expect(meta).toEqual({
      resource: AUDIENCE,
      authorization_servers: [ISSUER],
      scopes_supported: ["mcp.invoke"],
      bearer_methods_supported: ["header"],
    });

    const resp = createProtectedResourceMetadataResponse({
      resource: AUDIENCE,
      authorizationServers: [ISSUER],
    });
    expect(resp.status).toBe(200);
    expect(resp.headers.get("Content-Type")).toContain("application/json");
    expect(resp.headers.get("X-Content-Type-Options")).toBe("nosniff");

    const hdr = buildWwwAuthenticateHeader({
      realm: "mcp",
      resourceMetadataUrl: "https://notes.example.com/.well-known/oauth-protected-resource",
      scope: "mcp.invoke",
    });
    expect(hdr).toBe(
      'Bearer realm="mcp", resource_metadata="https://notes.example.com/.well-known/oauth-protected-resource", scope="mcp.invoke"',
    );

    // Rejects CRLF header injection
    expect(() => buildWwwAuthenticateHeader({ realm: "mcp\r\nX-Injected: 1" })).toThrow(TypeError);
  });

  test("authenticateRequest fails closed by default, supports static + Interface OAuth, and guards allowUnauthenticated", async () => {
    const req = (bearer?: string) =>
      new Request(
        AUDIENCE,
        bearer ? { headers: { Authorization: `Bearer ${bearer}` } } : undefined,
      );

    // Default fail-closed
    const denied = await authenticateRequest(req(), {});
    expect(denied.ok).toBe(false);
    if (!denied.ok) {
      expect(denied.status).toBe(401);
      expect(denied.wwwAuthenticate).toContain('Bearer realm="mcp"');
    }

    // Explicit allowUnauthenticated when NO auth mechanism configured
    const open = await authenticateRequest(req(), { allowUnauthenticated: true });
    expect(open).toEqual({ ok: true, method: "unauthenticated", subject: "anonymous" });

    // Static token configured -> allowUnauthenticated MUST NOT bypass!
    const guarded = await authenticateRequest(req(), {
      staticToken: "write-only-secret-token",
      allowUnauthenticated: true,
    });
    expect(guarded.ok).toBe(false);

    const staticOk = await authenticateRequest(req("write-only-secret-token"), {
      staticToken: "write-only-secret-token",
    });
    expect(staticOk).toEqual({ ok: true, method: "static_token", subject: "static-token" });

    // Combined static token + Takosumi Interface OAuth
    const mock = createMockInterfaceOAuthFetch({
      issuerUrl: ISSUER,
      tokens: { taksrv_live: validTokenRecord() },
    });
    const oauthOk = await authenticateRequest(req("taksrv_live"), {
      staticToken: "write-only-secret-token",
      interfaceOAuth: {
        issuerUrl: ISSUER,
        expectedAudience: AUDIENCE,
        workspaceId: "ws_01",
        capsuleId: "cap_01",
        fetch: mock.fetch,
      },
      resourceMetadataUrl: "https://notes.example.com/.well-known/oauth-protected-resource",
    });
    expect(oauthOk.ok).toBe(true);
    if (oauthOk.ok && oauthOk.method === "interface_oauth") {
      expect(oauthOk.subject).toBe("usr_owner_01");
    }

    const oauthFail = await authenticateRequest(req("taksrv_bad"), {
      interfaceOAuth: {
        issuerUrl: ISSUER,
        expectedAudience: AUDIENCE,
        workspaceId: "ws_01",
        capsuleId: "cap_01",
        fetch: mock.fetch,
      },
      resourceMetadataUrl: "https://notes.example.com/.well-known/oauth-protected-resource",
    });
    expect(oauthFail.ok).toBe(false);
    if (!oauthFail.ok) {
      expect(oauthFail.wwwAuthenticate).toContain("resource_metadata=");
      expect(oauthFail.wwwAuthenticate).toContain('error="invalid_token"');
    }
  });
});
