/**
 * Pure WebCrypto authentication & Takosumi v2.6 Interface OAuth primitives:
 * - Constant-time `timingSafeEqual` via ephemeral-key HMAC-SHA-256
 * - Opaque `taksrv_*` Takosumi Interface OAuth verification via `${issuerUrl}/oauth/userinfo`
 *   with bounded fetch timeout & optional positive-only short-TTL cache
 * - RFC 9728 OAuth 2.0 Protected Resource Metadata + `WWW-Authenticate` builder
 * - Fail-closed `authenticateRequest` middleware helper
 *
 * Pure Web Standard — zero node:* or bun:* imports.
 */

import { type SecurityHeadersOptions, jsonResponse, readBoundedBytes } from "./http.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export const TAKOSUMI_INTERFACE_TOKEN_PREFIX = "taksrv_";
const MAX_BEARER_LENGTH = 8_192;
const MAX_EVIDENCE_ID_LENGTH = 512;
const DEFAULT_USERINFO_TIMEOUT_MS = 5_000;
const MAX_USERINFO_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_USERINFO_BYTES = 64 * 1024;
const DEFAULT_CACHE_TTL_MS = 30_000;
const MAX_CACHE_TTL_MS = 300_000;
const DEFAULT_CACHE_MAX_ENTRIES = 256;

export interface TakosumiInterfaceEvidence {
  readonly workspace_id: string;
  readonly capsule_id: string;
  readonly interface_id: string;
  readonly interface_binding_id: string;
  readonly interface_resolved_revision: number;
}

export interface TakosumiInterfaceClaims {
  readonly token_use: "interface_oauth";
  readonly sub: string;
  readonly aud: string;
  readonly scope: string;
  readonly scopes: readonly string[];
  readonly exp?: number;
  readonly takosumi: TakosumiInterfaceEvidence;
}

export interface InterfaceTokenCache {
  get(key: string, nowMs?: number): TakosumiInterfaceClaims | null;
  set(key: string, claims: TakosumiInterfaceClaims, expiresAtMs: number, nowMs?: number): void;
  delete(key: string): void;
  clear(): void;
  readonly size: number;
  readonly ttlMs: number;
}

export interface InterfaceTokenCacheOptions {
  /** Positive cache TTL in milliseconds (default 30,000, max 300,000). */
  readonly ttlMs?: number;
  /** Maximum cached valid token entries (default 256). */
  readonly maxEntries?: number;
}

export interface VerifyInterfaceTokenOptions {
  readonly token: string;
  readonly issuerUrl: string;
  readonly expectedAudience: string;
  readonly workspaceId: string;
  readonly capsuleId: string;
  /** Required OAuth scope(s); defaults to `"mcp.invoke"`. */
  readonly requiredScope?: string | readonly string[];
  /** Optional subject allowlist (single workspace owner `sub`). */
  readonly ownerSub?: string;
  /** Bounded fetch timeout in milliseconds (default 5,000; max 60,000). */
  readonly timeoutMs?: number;
  /** Maximum response body bytes read from `/oauth/userinfo` (default 65,536). */
  readonly maxResponseBytes?: number;
  /** Optional positive-only in-memory short-TTL cache (never caches failures). */
  readonly cache?: InterfaceTokenCache;
  /** Optional custom `fetch` implementation (for tests or custom routing). */
  readonly fetch?: typeof fetch;
  /** Allow `http://localhost` or `http://127.0.0.1` issuer URLs for local tests only. */
  readonly allowInsecureLocalhost?: boolean;
  /** Optional clock override in epoch milliseconds (for deterministic tests). */
  readonly nowMs?: () => number;
}

export type VerifyInterfaceTokenResult =
  | {
      readonly ok: true;
      readonly claims: TakosumiInterfaceClaims;
      readonly cached: boolean;
    }
  | {
      readonly ok: false;
      readonly reason: string;
    };

export interface ProtectedResourceMetadataOptions {
  readonly resource: string;
  readonly authorizationServers: readonly string[];
  readonly scopesSupported?: readonly string[];
  readonly bearerMethodsSupported?: readonly string[];
  readonly resourceDocumentation?: string;
  readonly allowInsecureLocalhost?: boolean;
}

export interface OAuthProtectedResourceMetadata {
  readonly resource: string;
  readonly authorization_servers: readonly string[];
  readonly scopes_supported: readonly string[];
  readonly bearer_methods_supported: readonly string[];
  readonly resource_documentation?: string;
}

export interface WwwAuthenticateOptions {
  readonly realm?: string;
  readonly resourceMetadataUrl?: string;
  readonly scope?: string;
  readonly error?: string;
  readonly errorDescription?: string;
}

export interface AuthenticateRequestOptions {
  /** Static Bearer token (e.g. Write-Only `MCP_AUTH_TOKEN` or `APP_ACCESS_TOKEN`). */
  readonly staticToken?: string;
  /** Takosumi Interface OAuth configuration for opaque `taksrv_*` Bearer tokens. */
  readonly interfaceOAuth?: Omit<VerifyInterfaceTokenOptions, "token">;
  /**
   * Explicitly permit unauthenticated requests ONLY when neither `staticToken`
   * nor `interfaceOAuth` is configured. Defaults to `false` (fail-closed).
   */
  readonly allowUnauthenticated?: boolean;
  /** Realm for `WWW-Authenticate` challenges (default `"mcp"`). */
  readonly realm?: string;
  /** RFC 9728 metadata URL for `WWW-Authenticate` `resource_metadata="..."`. */
  readonly resourceMetadataUrl?: string;
  /** Optional OAuth scope hint for `WWW-Authenticate`. */
  readonly scope?: string;
}

export type AuthenticateRequestResult =
  | {
      readonly ok: true;
      readonly method: "static_token";
      readonly subject: string;
    }
  | {
      readonly ok: true;
      readonly method: "interface_oauth";
      readonly subject: string;
      readonly claims: TakosumiInterfaceClaims;
      readonly cached: boolean;
    }
  | {
      readonly ok: true;
      readonly method: "unauthenticated";
      readonly subject: "anonymous";
    }
  | {
      readonly ok: false;
      readonly status: 401;
      readonly error: string;
      readonly wwwAuthenticate: string;
    };

function toUint8Array(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    return textEncoder.encode(input);
  }
  const copy = new Uint8Array(input.byteLength);
  copy.set(input);
  return copy;
}

/**
 * Pure WebCrypto constant-time equality check using an ephemeral random HMAC-SHA-256 key.
 * Both inputs are hashed into fixed 32-byte digests and compared byte-by-byte with XOR
 * so length differences never leak via early return.
 */
export async function timingSafeEqual(
  a: string | Uint8Array,
  b: string | Uint8Array,
): Promise<boolean> {
  const randomKey = crypto.getRandomValues(new Uint8Array(32));
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    randomKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const [macA, macB] = await Promise.all([
    crypto.subtle.sign("HMAC", hmacKey, toUint8Array(a)),
    crypto.subtle.sign("HMAC", hmacKey, toUint8Array(b)),
  ]);
  const bytesA = new Uint8Array(macA);
  const bytesB = new Uint8Array(macB);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i]! ^ bytesB[i]!;
  }
  return diff === 0;
}

function hasControlChars(str: string, allowTab = false): boolean {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (allowTab && code === 0x09) continue;
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function hasWhitespaceOrControlChars(str: string): boolean {
  return /\s/u.test(str) || hasControlChars(str);
}

/**
 * Extracts a strict RFC 6750 Bearer token from the `Authorization` header.
 * Rejects empty tokens, embedded whitespace, and ASCII control characters.
 */
export function extractBearerToken(request: Request): string | null {
  const header = request.headers.get("Authorization");
  if (!header) return null;
  const trimmed = header.trim();
  const match = /^Bearer[ \t]+([^\s]+)$/iu.exec(trimmed);
  if (!match || !match[1]) return null;
  const token = match[1];
  if (token.length > MAX_BEARER_LENGTH || hasControlChars(token)) {
    return null;
  }
  return token;
}

function isAllowedHttpsUrl(raw: string, allowInsecureLocalhost: boolean): URL | null {
  try {
    const parsed = new URL(raw);
    if (parsed.username !== "" || parsed.password !== "") return null;
    if (parsed.protocol === "https:") return parsed;
    if (
      allowInsecureLocalhost &&
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
    ) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function isBoundedId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_EVIDENCE_ID_LENGTH &&
    value === value.trim() &&
    !hasWhitespaceOrControlChars(value)
  );
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function cloneClaims(claims: TakosumiInterfaceClaims): TakosumiInterfaceClaims {
  return {
    token_use: claims.token_use,
    sub: claims.sub,
    aud: claims.aud,
    scope: claims.scope,
    scopes: [...claims.scopes],
    ...(claims.exp !== undefined ? { exp: claims.exp } : {}),
    takosumi: { ...claims.takosumi },
  };
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Creates a bounded, positive-only in-memory short-TTL verification cache for
 * `verifyTakosumiInterfaceToken`. Negative/invalid tokens are NEVER cached.
 */
export function createInterfaceTokenCache(
  options?: InterfaceTokenCacheOptions,
): InterfaceTokenCache {
  const ttlMs = options?.ttlMs ?? DEFAULT_CACHE_TTL_MS;
  const maxEntries = options?.maxEntries ?? DEFAULT_CACHE_MAX_ENTRIES;

  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > MAX_CACHE_TTL_MS) {
    throw new RangeError(`Cache ttlMs must be an integer in 1..${MAX_CACHE_TTL_MS}`);
  }
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
    throw new RangeError("Cache maxEntries must be a positive integer");
  }

  const entries = new Map<string, { claims: TakosumiInterfaceClaims; expiresAtMs: number }>();

  const pruneExpired = (nowMs: number): void => {
    for (const [k, v] of entries) {
      if (nowMs >= v.expiresAtMs) {
        entries.delete(k);
      }
    }
  };

  return {
    ttlMs,
    get size(): number {
      return entries.size;
    },
    get(key: string, nowMs = Date.now()): TakosumiInterfaceClaims | null {
      const entry = entries.get(key);
      if (!entry) return null;
      if (nowMs >= entry.expiresAtMs) {
        entries.delete(key);
        return null;
      }
      return cloneClaims(entry.claims);
    },
    set(
      key: string,
      claims: TakosumiInterfaceClaims,
      expiresAtMs: number,
      nowMs = Date.now(),
    ): void {
      if (expiresAtMs <= nowMs) return;
      if (entries.size >= maxEntries && !entries.has(key)) {
        pruneExpired(nowMs);
        while (entries.size >= maxEntries) {
          const oldest = entries.keys().next().value;
          if (oldest === undefined) break;
          entries.delete(oldest);
        }
      }
      entries.set(key, { claims: cloneClaims(claims), expiresAtMs });
    },
    delete(key: string): void {
      entries.delete(key);
    },
    clear(): void {
      entries.clear();
    },
  };
}

function normalizeRequiredScopes(requiredScope?: string | readonly string[]): string[] | null {
  if (requiredScope === undefined) return ["mcp.invoke"];
  const rawList = typeof requiredScope === "string" ? requiredScope.split(/\s+/u) : requiredScope;
  const scopes = rawList.map((s) => s.trim()).filter(Boolean);
  if (scopes.length === 0) return null;
  for (const s of scopes) {
    if (hasWhitespaceOrControlChars(s)) return null;
  }
  return Array.from(new Set(scopes)).sort();
}

/**
 * Verifies an opaque Takosumi Interface OAuth Bearer token (`taksrv_*`) against
 * `${issuerUrl}/oauth/userinfo`, strictly validating:
 * - `token_use === "interface_oauth"`
 * - exact `aud` match
 * - required scope(s) (default `"mcp.invoke"`)
 * - `takosumi.workspace_id`, `takosumi.capsule_id`, `takosumi.interface_id`,
 *   `takosumi.interface_binding_id`, and positive integer `takosumi.interface_resolved_revision`
 * - optional `ownerSub` and `exp` claims
 *
 * Uses a bounded fetch timeout (`redirect: "manual"`) and optional positive-only cache.
 */
export async function verifyTakosumiInterfaceToken(
  options: VerifyInterfaceTokenOptions,
): Promise<VerifyInterfaceTokenResult> {
  const nowFn = options.nowMs ?? Date.now;
  const allowLocal = Boolean(options.allowInsecureLocalhost);

  const issuerRaw = options.issuerUrl.trim().replace(/\/+$/u, "");
  const parsedIssuer = isAllowedHttpsUrl(issuerRaw, allowLocal);
  if (!parsedIssuer || parsedIssuer.search !== "" || parsedIssuer.hash !== "") {
    return { ok: false, reason: "Invalid issuerUrl: must be a clean https:// origin/base URL" };
  }

  const workspaceId = options.workspaceId.trim();
  const capsuleId = options.capsuleId.trim();
  const expectedAudience = options.expectedAudience.trim();
  const ownerSub = options.ownerSub?.trim() || undefined;
  const requiredScopes = normalizeRequiredScopes(options.requiredScope);

  if (
    !isBoundedId(workspaceId) ||
    !isBoundedId(capsuleId) ||
    !expectedAudience ||
    hasWhitespaceOrControlChars(expectedAudience) ||
    !requiredScopes
  ) {
    return { ok: false, reason: "Invalid verification parameters" };
  }

  const token = options.token;
  if (
    typeof token !== "string" ||
    !token.startsWith(TAKOSUMI_INTERFACE_TOKEN_PREFIX) ||
    token.length <= TAKOSUMI_INTERFACE_TOKEN_PREFIX.length ||
    token.length > MAX_BEARER_LENGTH ||
    token !== token.trim() ||
    hasWhitespaceOrControlChars(token)
  ) {
    return { ok: false, reason: "Invalid Takosumi interface token format" };
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_USERINFO_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_USERINFO_TIMEOUT_MS) {
    throw new RangeError(`timeoutMs must be an integer in 1..${MAX_USERINFO_TIMEOUT_MS}`);
  }

  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_USERINFO_BYTES;

  // Bind cache key to SHA-256 of token + all validation parameters (never store raw token as key)
  let cacheKey: string | undefined;
  if (options.cache) {
    cacheKey = await sha256Hex(
      JSON.stringify([
        token,
        issuerRaw,
        expectedAudience,
        workspaceId,
        capsuleId,
        ownerSub ?? "",
        requiredScopes,
      ]),
    );
    const hit = options.cache.get(cacheKey, nowFn());
    if (hit) {
      if (hit.exp !== undefined && Math.floor(nowFn() / 1000) >= hit.exp) {
        options.cache.delete(cacheKey);
      } else {
        return { ok: true, claims: hit, cached: true };
      }
    }
  }

  const endpoint = `${issuerRaw}/oauth/userinfo`;
  const fetchFn = options.fetch ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let response: Response;
  try {
    response = await fetchFn(endpoint, {
      method: "GET",
      headers: {
        accept: "application/json",
        authorization: `Bearer ${token}`,
      },
      redirect: "manual",
      signal: controller.signal,
    });
  } catch (err) {
    const aborted =
      controller.signal.aborted || (err instanceof Error && err.name === "AbortError");
    return {
      ok: false,
      reason: aborted ? "Userinfo verification timed out" : "Userinfo request failed",
    };
  } finally {
    clearTimeout(timer);
  }

  if (response.status !== 200) {
    await response.body?.cancel().catch(() => {});
    return { ok: false, reason: `Userinfo endpoint rejected token (HTTP ${response.status})` };
  }

  const bounded = await readBoundedBytes(response, maxResponseBytes);
  if (!bounded.ok) {
    return { ok: false, reason: "Userinfo response exceeded size limit" };
  }

  let rawClaims: unknown;
  try {
    rawClaims = JSON.parse(textDecoder.decode(bounded.bytes));
  } catch {
    return { ok: false, reason: "Userinfo endpoint returned invalid JSON" };
  }

  if (!isPlainObject(rawClaims)) {
    return { ok: false, reason: "Userinfo response must be a JSON object" };
  }

  if (rawClaims.token_use !== "interface_oauth") {
    return { ok: false, reason: 'Invalid token_use (expected "interface_oauth")' };
  }
  if (!isBoundedId(rawClaims.sub)) {
    return { ok: false, reason: "Missing or invalid sub claim" };
  }
  if (ownerSub && rawClaims.sub !== ownerSub) {
    return { ok: false, reason: "Token subject does not match ownerSub" };
  }
  if (rawClaims.aud !== expectedAudience) {
    return { ok: false, reason: "Audience mismatch" };
  }

  const scopeStr = typeof rawClaims.scope === "string" ? rawClaims.scope.trim() : "";
  const scopes = scopeStr ? scopeStr.split(/\s+/u).filter(Boolean) : [];
  for (const required of requiredScopes) {
    if (!scopes.includes(required)) {
      return { ok: false, reason: `Missing required scope "${required}"` };
    }
  }

  let exp: number | undefined;
  if (rawClaims.exp !== undefined) {
    if (typeof rawClaims.exp !== "number" || !Number.isFinite(rawClaims.exp)) {
      return { ok: false, reason: "Invalid exp claim" };
    }
    if (Math.floor(nowFn() / 1000) >= rawClaims.exp) {
      return { ok: false, reason: "Token has expired" };
    }
    exp = rawClaims.exp;
  }

  const evidence = rawClaims.takosumi;
  if (!isPlainObject(evidence)) {
    return { ok: false, reason: "Missing takosumi interface evidence" };
  }
  if (evidence.workspace_id !== workspaceId) {
    return { ok: false, reason: "workspace_id mismatch" };
  }
  if (evidence.capsule_id !== capsuleId) {
    return { ok: false, reason: "capsule_id mismatch" };
  }
  if (!isBoundedId(evidence.interface_id)) {
    return { ok: false, reason: "Missing or invalid interface_id" };
  }
  if (!isBoundedId(evidence.interface_binding_id)) {
    return { ok: false, reason: "Missing or invalid interface_binding_id" };
  }
  if (
    typeof evidence.interface_resolved_revision !== "number" ||
    !Number.isSafeInteger(evidence.interface_resolved_revision) ||
    evidence.interface_resolved_revision <= 0
  ) {
    return {
      ok: false,
      reason: "interface_resolved_revision must be a positive safe integer",
    };
  }

  const claims: TakosumiInterfaceClaims = {
    token_use: "interface_oauth",
    sub: rawClaims.sub,
    aud: rawClaims.aud,
    scope: scopeStr,
    scopes,
    ...(exp !== undefined ? { exp } : {}),
    takosumi: {
      workspace_id: evidence.workspace_id,
      capsule_id: evidence.capsule_id,
      interface_id: evidence.interface_id,
      interface_binding_id: evidence.interface_binding_id,
      interface_resolved_revision: evidence.interface_resolved_revision,
    },
  };

  // Positive-only caching (never cache failed verifications; never exceed token exp)
  if (options.cache && cacheKey) {
    const now = nowFn();
    const maxExpMs = exp !== undefined ? exp * 1000 : Number.POSITIVE_INFINITY;
    const expiresAtMs = Math.min(now + options.cache.ttlMs, maxExpMs);
    if (expiresAtMs > now) {
      options.cache.set(cacheKey, claims, expiresAtMs, now);
    }
  }

  return { ok: true, claims, cached: false };
}

/**
 * Builds an RFC 9728 OAuth 2.0 Protected Resource Metadata document for
 * `/.well-known/oauth-protected-resource`.
 */
export function buildOAuthProtectedResourceMetadata(
  options: ProtectedResourceMetadataOptions,
): OAuthProtectedResourceMetadata {
  const allowLocal = Boolean(options.allowInsecureLocalhost);
  const resource = options.resource.trim();
  if (!isAllowedHttpsUrl(resource, allowLocal)) {
    throw new TypeError("Protected resource URL must be a valid https:// URL");
  }
  if (!Array.isArray(options.authorizationServers) || options.authorizationServers.length === 0) {
    throw new TypeError("authorizationServers must contain at least one authorization server URL");
  }
  const authorizationServers = options.authorizationServers.map((raw) => {
    const trimmed = raw.trim().replace(/\/+$/u, "");
    const parsed = isAllowedHttpsUrl(trimmed, allowLocal);
    if (!parsed || parsed.search !== "" || parsed.hash !== "") {
      throw new TypeError(`Invalid authorization server URL: "${raw}"`);
    }
    return trimmed;
  });

  const scopesSupported = options.scopesSupported ? [...options.scopesSupported] : ["mcp.invoke"];
  const bearerMethodsSupported = options.bearerMethodsSupported
    ? [...options.bearerMethodsSupported]
    : ["header"];

  let resourceDocumentation: string | undefined;
  if (options.resourceDocumentation !== undefined) {
    const trimmed = options.resourceDocumentation.trim();
    if (!isAllowedHttpsUrl(trimmed, allowLocal)) {
      throw new TypeError("resourceDocumentation must be a valid https:// URL");
    }
    resourceDocumentation = trimmed;
  }

  return {
    resource,
    authorization_servers: authorizationServers,
    scopes_supported: scopesSupported,
    bearer_methods_supported: bearerMethodsSupported,
    ...(resourceDocumentation ? { resource_documentation: resourceDocumentation } : {}),
  };
}

/**
 * Creates a JSON `Response` for `/.well-known/oauth-protected-resource` (RFC 9728).
 */
export function createProtectedResourceMetadataResponse(
  options: ProtectedResourceMetadataOptions,
  extraHeaders?: HeadersInit,
  securityOptions?: SecurityHeadersOptions,
): Response {
  const metadata = buildOAuthProtectedResourceMetadata(options);
  return jsonResponse(metadata, 200, extraHeaders, securityOptions);
}

function escapeQuotedHeaderValue(value: string, name: string): string {
  if (hasControlChars(value, true)) {
    throw new TypeError(`WWW-Authenticate ${name} contains forbidden control characters`);
  }
  return value.replace(/\\/gu, "\\\\").replace(/"/gu, '\\"');
}

/**
 * Builds an RFC 6750 + RFC 9728 `WWW-Authenticate: Bearer ...` challenge header.
 */
export function buildWwwAuthenticateHeader(options?: WwwAuthenticateOptions): string {
  const params: string[] = [];
  const realm = options?.realm ?? "mcp";
  params.push(`realm="${escapeQuotedHeaderValue(realm, "realm")}"`);

  if (options?.resourceMetadataUrl) {
    params.push(
      `resource_metadata="${escapeQuotedHeaderValue(options.resourceMetadataUrl, "resourceMetadataUrl")}"`,
    );
  }
  if (options?.scope) {
    params.push(`scope="${escapeQuotedHeaderValue(options.scope, "scope")}"`);
  }
  if (options?.error) {
    params.push(`error="${escapeQuotedHeaderValue(options.error, "error")}"`);
  }
  if (options?.errorDescription) {
    params.push(
      `error_description="${escapeQuotedHeaderValue(options.errorDescription, "errorDescription")}"`,
    );
  }

  return `Bearer ${params.join(", ")}`;
}

/**
 * Fail-closed Bearer authentication helper supporting:
 * 1. Static Write-Only Bearer secret (`staticToken`, constant-time verified)
 * 2. Takosumi Interface OAuth opaque tokens (`taksrv_*` via `/oauth/userinfo`)
 * 3. Explicit `allowUnauthenticated: true` ONLY when no auth mechanism is configured
 */
export async function authenticateRequest(
  request: Request,
  options: AuthenticateRequestOptions = {},
): Promise<AuthenticateRequestResult> {
  const staticToken = options.staticToken?.trim() || "";
  const hasStatic = staticToken.length > 0;
  const hasInterfaceOAuth = Boolean(options.interfaceOAuth);
  const bearer = extractBearerToken(request);

  if (hasStatic && bearer && (await timingSafeEqual(bearer, staticToken))) {
    return { ok: true, method: "static_token", subject: "static-token" };
  }

  if (hasInterfaceOAuth && bearer && bearer.startsWith(TAKOSUMI_INTERFACE_TOKEN_PREFIX)) {
    const verified = await verifyTakosumiInterfaceToken({
      ...options.interfaceOAuth!,
      token: bearer,
    });
    if (verified.ok) {
      return {
        ok: true,
        method: "interface_oauth",
        subject: verified.claims.sub,
        claims: verified.claims,
        cached: verified.cached,
      };
    }
  }

  // Only allow unauthenticated access when explicitly enabled AND no auth provider is configured
  if (options.allowUnauthenticated === true && !hasStatic && !hasInterfaceOAuth) {
    return { ok: true, method: "unauthenticated", subject: "anonymous" };
  }

  const wwwAuthenticate = buildWwwAuthenticateHeader({
    realm: options.realm ?? "mcp",
    resourceMetadataUrl: options.resourceMetadataUrl,
    scope: options.scope,
    ...(bearer ? { error: "invalid_token" } : {}),
  });

  return {
    ok: false,
    status: 401,
    error: "Unauthorized: valid Bearer token required",
    wwwAuthenticate,
  };
}
