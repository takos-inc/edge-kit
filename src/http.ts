/**
 * Pure Web Standard HTTP security & payload utilities for Takoform Edge 1.0.0 Workers.
 * Zero node:* or bun:* imports.
 */

const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export const DEFAULT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

export const DEFAULT_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=()";

export interface SecurityHeadersOptions {
  /** Override the default Content-Security-Policy, or set `false` to omit it. */
  readonly contentSecurityPolicy?: string | false;
  /** Override X-Frame-Options (defaults to `"DENY"`), or set `false` to omit it. */
  readonly frameOptions?: "DENY" | "SAMEORIGIN" | false;
  /** Override Referrer-Policy (defaults to `"no-referrer"`). */
  readonly referrerPolicy?: string;
  /** Override Permissions-Policy, or set `false` to omit it. */
  readonly permissionsPolicy?: string | false;
  /** Optional Strict-Transport-Security header value (e.g. `"max-age=63072000; includeSubDomains"`). */
  readonly strictTransportSecurity?: string;
  /** Additional headers applied after default security headers. */
  readonly extraHeaders?: HeadersInit;
}

export interface ReadableHttpMessage {
  readonly headers: Headers;
  readonly body: ReadableStream<Uint8Array> | null;
  arrayBuffer(): Promise<ArrayBuffer>;
}

export type BoundedBytesResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly status: 400 | 413; readonly error: string };

export type BoundedJsonResult<T = unknown> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly status: 400 | 413; readonly error: string };

export type PathParamDecodeResult =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly error: string };

/**
 * RFC 9457 Problem Details payload.
 */
export interface ProblemDetails {
  readonly status: number;
  readonly title: string;
  readonly type?: string;
  readonly detail?: string;
  readonly instance?: string;
  readonly [extension: string]: unknown;
}

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

/**
 * Clones a Response with strict default security headers applied.
 */
export function withSecurityHeaders(response: Response, opts?: SecurityHeadersOptions): Response {
  const headers = new Headers(response.headers);

  if (opts?.contentSecurityPolicy !== false) {
    headers.set("Content-Security-Policy", opts?.contentSecurityPolicy ?? DEFAULT_CSP);
  }
  headers.set("X-Content-Type-Options", "nosniff");
  if (opts?.frameOptions !== false) {
    headers.set("X-Frame-Options", opts?.frameOptions ?? "DENY");
  }
  headers.set("Referrer-Policy", opts?.referrerPolicy ?? "no-referrer");
  if (opts?.permissionsPolicy !== false) {
    headers.set("Permissions-Policy", opts?.permissionsPolicy ?? DEFAULT_PERMISSIONS_POLICY);
  }
  if (opts?.strictTransportSecurity) {
    headers.set("Strict-Transport-Security", opts.strictTransportSecurity);
  }
  if (opts?.extraHeaders) {
    const extras = new Headers(opts.extraHeaders);
    extras.forEach((value, key) => {
      if (key.toLowerCase() === "set-cookie") {
        headers.append(key, value);
      } else {
        headers.set(key, value);
      }
    });
  }

  const body = NULL_BODY_STATUSES.has(response.status) ? null : response.body;
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/**
 * Incrementally reads a Request/Response body up to `maxBytes` without buffering unbounded data.
 * Protects against omitted or spoofed Content-Length headers.
 */
export async function readBoundedBytes(
  message: ReadableHttpMessage,
  maxBytes: number,
): Promise<BoundedBytesResult> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new RangeError("maxBytes must be a non-negative safe integer");
  }

  const rawLength = message.headers.get("Content-Length")?.trim();
  if (rawLength && /^\d+$/u.test(rawLength)) {
    const declared = Number(rawLength);
    if (declared > maxBytes) {
      return { ok: false, status: 413, error: "Payload too large" };
    }
  }

  if (!message.body) {
    try {
      const bytes = new Uint8Array(await message.arrayBuffer());
      if (bytes.byteLength > maxBytes) {
        return { ok: false, status: 413, error: "Payload too large" };
      }
      return { ok: true, bytes };
    } catch {
      return { ok: false, status: 400, error: "Unable to read request body" };
    }
  }

  let reader: ReadableStreamDefaultReader<Uint8Array>;
  try {
    reader = message.body.getReader();
  } catch {
    return { ok: false, status: 400, error: "Request body stream is unavailable" };
  }

  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      const chunk =
        value instanceof Uint8Array
          ? value
          : new Uint8Array(
              (value as ArrayBufferView).buffer,
              (value as ArrayBufferView).byteOffset,
              (value as ArrayBufferView).byteLength,
            );
      total += chunk.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, status: 413, error: "Payload too large" };
      }
      chunks.push(chunk);
    }
  } catch {
    return { ok: false, status: 400, error: "Unable to read request body" };
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: combined };
}

/**
 * Reads and parses a UTF-8 JSON body with a strict streaming byte cap.
 */
export async function readBoundedJson<T = unknown>(
  message: ReadableHttpMessage,
  maxBytes = 1024 * 1024,
): Promise<BoundedJsonResult<T>> {
  const read = await readBoundedBytes(message, maxBytes);
  if (!read.ok) return read;

  let text: string;
  try {
    text = utf8Decoder.decode(read.bytes);
  } catch {
    return { ok: false, status: 400, error: "Invalid UTF-8 in JSON payload" };
  }

  try {
    return { ok: true, data: JSON.parse(text) as T };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON payload" };
  }
}

/**
 * Safely decodes a percent-encoded URL path segment without throwing URIError.
 */
export function safeDecodePathParam(segment: string): PathParamDecodeResult {
  if (typeof segment !== "string") {
    return { ok: false, error: "Path parameter must be a string" };
  }
  try {
    return { ok: true, value: decodeURIComponent(segment) };
  } catch {
    return { ok: false, error: "Malformed percent-encoded path parameter" };
  }
}

function assertBodyAllowedStatus(status: number, caller: string): void {
  if (!Number.isInteger(status) || status < 200 || status > 599 || NULL_BODY_STATUSES.has(status)) {
    throw new RangeError(
      `${caller} status must be a body-capable HTTP status code (200-599, excluding 204, 205, 304)`,
    );
  }
}

/**
 * Creates a JSON Response with UTF-8 content type, default `Cache-Control: no-store`,
 * and strict security headers.
 */
export function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: HeadersInit,
  securityOptions?: SecurityHeadersOptions,
): Response {
  assertBodyAllowedStatus(status, "jsonResponse");
  const serialized = JSON.stringify(data);
  if (serialized === undefined) {
    throw new TypeError("jsonResponse data must be JSON-serializable");
  }
  const headers = new Headers(extraHeaders);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json; charset=utf-8");
  }
  if (!headers.has("Cache-Control")) {
    headers.set("Cache-Control", "no-store");
  }
  return withSecurityHeaders(new Response(serialized, { status, headers }), securityOptions);
}

/**
 * Creates an RFC 9457 Problem Details (`application/problem+json`) Response
 * with strict security headers.
 */
export function problemResponse(
  problem: ProblemDetails,
  extraHeaders?: HeadersInit,
  securityOptions?: SecurityHeadersOptions,
): Response {
  assertBodyAllowedStatus(problem.status, "problemResponse");

  const { status, title, type, detail, instance, ...extensions } = problem;
  const payload: Record<string, unknown> = {
    type: type ?? "about:blank",
    title,
    status,
    ...(detail !== undefined ? { detail } : {}),
    ...(instance !== undefined ? { instance } : {}),
    ...extensions,
  };

  const headers = new Headers(extraHeaders);
  headers.set("Content-Type", "application/problem+json; charset=utf-8");
  if (!headers.has("Cache-Control")) {
    headers.set("Cache-Control", "no-store");
  }
  return withSecurityHeaders(
    new Response(JSON.stringify(payload), { status, headers }),
    securityOptions,
  );
}

/**
 * Resolves the canonical origin from an explicit `configuredAppUrl` (preferred when valid)
 * or falls back to `new URL(request.url).origin`.
 */
export function getCanonicalOrigin(request: Request, configuredAppUrl?: string): string {
  const trimmed = configuredAppUrl?.trim();
  if (trimmed) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.origin;
      }
    } catch {
      // Fall back to request URL origin
    }
  }
  return new URL(request.url).origin;
}
