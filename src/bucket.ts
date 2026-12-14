/**
 * Dual-runtime ObjectBucket client for:
 * 1. Takoform Edge ObjectBucket/1.0.0 (`head`, `get`, `put`, `delete`, `list`,
 *    EOF-counted unknown-length & known-length streams, closed options, single-key delete)
 * 2. Cloudflare R2 (`head`, `get`, `put`, `delete`, `list`, `httpMetadata`, `onlyIf`)
 *
 * Pure Web Standard — zero node:* or bun:* imports.
 */

const textEncoder = new TextEncoder();

export const EDGE_BUCKET_LIMITS = {
  maxKeyBytes: 979,
  defaultListLimit: 100,
  maxListPageObjects: 1000,
  maxSinglePutBytes: 314_572_800,
  maxObjectBytes: 5_368_709_120,
  maxContentTypeChars: 256,
  maxEtagChars: 256,
  maxCursorChars: 4096,
  maxDelimiterChars: 16,
} as const;

export type EdgeBucketErrorCode =
  | "invalid_key"
  | "invalid_body"
  | "value_too_large"
  | "precondition_failed"
  | "range_not_satisfiable"
  | "invalid_cursor"
  | "invalid_part"
  | "upload_not_found"
  | "not_found"
  | "backend_unavailable";

export class EdgeBucketError extends Error {
  readonly code: EdgeBucketErrorCode;

  constructor(code: EdgeBucketErrorCode, message: string) {
    super(message);
    this.name = code;
    this.code = code;
  }
}

export interface EdgeBucketRange {
  readonly offset: number;
  readonly length?: number;
}

export interface EdgeBucketPutOptions {
  readonly contentType?: string;
  readonly contentLength?: number;
  readonly ifMatch?: string;
  readonly ifNoneMatch?: "*";
}

export interface EdgeBucketGetOptions {
  readonly ifMatch?: string;
  readonly ifNoneMatch?: string;
  readonly range?: EdgeBucketRange;
}

export interface EdgeBucketListOptions {
  readonly prefix?: string;
  readonly cursor?: string;
  readonly delimiter?: string;
  readonly limit?: number;
}

export interface EdgeBucketPutResult {
  readonly etag: string;
  readonly size: number;
}

export interface EdgeBucketHead {
  readonly etag: string;
  readonly size: number;
  readonly contentType?: string;
  readonly uploadedAtMillis?: number;
}

export interface EdgeBucketObject {
  readonly body: ReadableStream<Uint8Array>;
  readonly etag: string;
  readonly size: number;
  readonly partial: boolean;
  readonly range?: EdgeBucketRange;
  readonly contentType?: string;
  arrayBuffer(): Promise<ArrayBuffer>;
  bytes(): Promise<Uint8Array>;
  text(): Promise<string>;
}

export interface EdgeBucketListItem {
  readonly key: string;
  readonly etag: string;
  readonly size: number;
  readonly uploadedAtMillis?: number;
}

export interface EdgeBucketListResult {
  readonly objects: EdgeBucketListItem[];
  readonly prefixes: string[];
  readonly truncated: boolean;
  readonly cursor?: string;
}

export type EdgeBucketPutBody = Uint8Array | ArrayBuffer | string | ReadableStream<Uint8Array>;

export interface EdgeObjectBucketV1Binding {
  head(key: string): Promise<EdgeBucketHead | null>;
  get(
    key: string,
    options?: {
      ifMatch?: string;
      ifNoneMatch?: string;
      range?: { offset: number; length?: number };
    },
  ): Promise<{
    body: ReadableStream<Uint8Array>;
    etag: string;
    size: number;
    partial?: boolean;
    range?: { offset: number; length?: number };
    contentType?: string;
  } | null>;
  put(
    key: string,
    body: string | ArrayBuffer | ReadableStream<Uint8Array>,
    options?: {
      contentLength?: number;
      contentType?: string;
      ifMatch?: string;
      ifNoneMatch?: "*";
    },
  ): Promise<{ etag: string; size: number }>;
  delete(key: string): Promise<void>;
  list(options?: {
    prefix?: string;
    cursor?: string;
    delimiter?: string;
    limit?: number;
  }): Promise<{
    objects: EdgeBucketListItem[];
    prefixes?: string[];
    truncated: boolean;
    cursor?: string;
  }>;
  createMultipartUpload?(
    key: string,
    options?: { contentType?: string },
  ): Promise<{
    uploadId: string;
  }>;
  uploadPart(
    key: string,
    uploadId: string,
    partNumber: number,
    body: string | ArrayBuffer | ReadableStream<Uint8Array>,
    options?: { contentLength?: number },
  ): Promise<{ etag: string; partNumber: number }>;
  completeMultipartUpload?(
    key: string,
    uploadId: string,
    parts: readonly { partNumber: number; etag: string }[],
  ): Promise<{ etag: string; size: number }>;
  abortMultipartUpload?(key: string, uploadId: string): Promise<void>;
}

export type R2RangeLike =
  | { readonly offset?: number; readonly length?: number }
  | { readonly suffix: number };

export interface R2ObjectLike {
  readonly key?: string;
  readonly etag?: string;
  readonly httpEtag?: string;
  readonly size?: number;
  readonly uploaded?: Date;
  readonly httpMetadata?: { readonly contentType?: string };
  readonly body?: ReadableStream<Uint8Array>;
  readonly range?: R2RangeLike;
  arrayBuffer?: () => Promise<ArrayBuffer>;
}

export interface R2BucketLike {
  head?(key: string): Promise<R2ObjectLike | null>;
  get(
    key: string,
    options?: {
      onlyIf?: { etagMatches?: string; etagDoesNotMatch?: string };
      range?: { offset: number; length?: number };
    },
  ): Promise<R2ObjectLike | null>;
  put(
    key: string,
    value: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string | Blob,
    options?: {
      httpMetadata?: { contentType?: string };
      onlyIf?: { etagMatches?: string; etagDoesNotMatch?: string };
    },
  ): Promise<R2ObjectLike | null> | Promise<void>;
  delete(keys: string | string[]): Promise<void>;
  list?(options?: {
    prefix?: string;
    cursor?: string;
    delimiter?: string;
    limit?: number;
  }): Promise<{
    objects: R2ObjectLike[];
    truncated: boolean;
    cursor?: string;
    delimitedPrefixes?: string[];
  }>;
}

export type AnyBucketBinding = EdgeObjectBucketV1Binding | R2BucketLike;

export interface EdgeBucketClient {
  readonly runtime: "edge-v1" | "r2";
  head(key: string): Promise<EdgeBucketHead | null>;
  get(key: string, options?: EdgeBucketGetOptions): Promise<EdgeBucketObject | null>;
  getBytes(key: string, options?: EdgeBucketGetOptions): Promise<Uint8Array | null>;
  getText(key: string, options?: EdgeBucketGetOptions): Promise<string | null>;
  put(
    key: string,
    body: EdgeBucketPutBody,
    options?: EdgeBucketPutOptions,
  ): Promise<EdgeBucketPutResult>;
  delete(key: string): Promise<void>;
  list(options?: EdgeBucketListOptions): Promise<EdgeBucketListResult>;
}

const ALLOWED_PUT_OPTIONS = new Set(["contentType", "contentLength", "ifMatch", "ifNoneMatch"]);
const ALLOWED_GET_OPTIONS = new Set(["ifMatch", "ifNoneMatch", "range"]);
const ALLOWED_RANGE_OPTIONS = new Set(["offset", "length"]);
const ALLOWED_LIST_OPTIONS = new Set(["prefix", "cursor", "delimiter", "limit"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertClosedOptions(
  options: unknown,
  allowedKeys: ReadonlySet<string>,
  label: string,
): void {
  if (options === undefined) return;
  if (!isPlainObject(options)) {
    throw new TypeError(`${label} options must be a plain object`);
  }
  for (const key of Object.keys(options)) {
    if (!allowedKeys.has(key)) {
      throw new TypeError(`Unknown ${label} option "${key}"`);
    }
  }
}

// Intentionally omits the /u flag to match UTF-16 surrogate pairs at the code-unit level:
// avoids per-character JS iteration via native regex scanning (and skips flat 1-byte strings on V8/workerd).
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

function validateKey(key: string): string {
  if (typeof key !== "string") {
    throw new TypeError("Object bucket key must be a string");
  }
  const bytes = textEncoder.encode(key).byteLength;
  if (bytes < 1 || bytes > EDGE_BUCKET_LIMITS.maxKeyBytes) {
    throw new EdgeBucketError(
      "invalid_key",
      `Object key UTF-8 length must be 1..${EDGE_BUCKET_LIMITS.maxKeyBytes} bytes`,
    );
  }
  return key;
}

function validateBoundedString(
  value: unknown,
  maxCodePoints: number,
  name: string,
  allowEmpty = false,
): string {
  if (typeof value !== "string") {
    throw new TypeError(`${name} must be a string`);
  }
  const utf16Len = value.length;
  if (!allowEmpty && utf16Len === 0) {
    throw new TypeError(`${name} length must be 1..${maxCodePoints}`);
  }
  if (utf16Len <= maxCodePoints) {
    return value;
  }
  if (Math.ceil(utf16Len / 2) > maxCodePoints || codePointLength(value) > maxCodePoints) {
    throw new TypeError(`${name} length must be ${allowEmpty ? 0 : 1}..${maxCodePoints}`);
  }
  return value;
}

function validateRange(range: unknown): EdgeBucketRange {
  assertClosedOptions(range, ALLOWED_RANGE_OPTIONS, "range");
  if (!isPlainObject(range)) {
    throw new TypeError("range must be a plain object");
  }
  const { offset, length } = range;
  if (
    typeof offset !== "number" ||
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    offset > EDGE_BUCKET_LIMITS.maxObjectBytes
  ) {
    throw new TypeError("range.offset must be a non-negative safe integer within object limits");
  }
  if (Object.hasOwn(range, "length")) {
    if (
      typeof length !== "number" ||
      !Number.isSafeInteger(length) ||
      length < 1 ||
      length > EDGE_BUCKET_LIMITS.maxObjectBytes
    ) {
      throw new TypeError("range.length must be a positive safe integer within object limits");
    }
    return { offset, length };
  }
  return { offset };
}

function toExactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(copy).set(bytes);
  return copy;
}

function wrapBucketObject(init: {
  body: ReadableStream<Uint8Array>;
  etag: string;
  size: number;
  partial: boolean;
  range?: EdgeBucketRange;
  contentType?: string;
}): EdgeBucketObject {
  return {
    body: init.body,
    etag: init.etag,
    size: init.size,
    partial: init.partial,
    ...(init.range ? { range: init.range } : {}),
    ...(init.contentType ? { contentType: init.contentType } : {}),
    arrayBuffer(): Promise<ArrayBuffer> {
      return new Response(init.body).arrayBuffer();
    },
    async bytes(): Promise<Uint8Array> {
      return new Uint8Array(await new Response(init.body).arrayBuffer());
    },
    text(): Promise<string> {
      return new Response(init.body).text();
    },
  };
}

/**
 * Type guard detecting a Takoform Edge `ObjectBucket/1.0.0` binding.
 * Edge exposes `uploadPart` directly on the bucket binding, whereas Cloudflare R2
 * puts `uploadPart` on the handle returned by `createMultipartUpload()`.
 */
export function isEdgeObjectBucketBinding(binding: unknown): binding is EdgeObjectBucketV1Binding {
  if (binding === null || typeof binding !== "object") return false;
  const b = binding as Partial<EdgeObjectBucketV1Binding>;
  return (
    typeof b.get === "function" &&
    typeof b.put === "function" &&
    typeof b.delete === "function" &&
    typeof b.uploadPart === "function"
  );
}

interface NormalizedPutArgs {
  readonly key: string;
  readonly body: ArrayBuffer | ReadableStream<Uint8Array>;
  readonly knownLength?: number;
  readonly declaredLength?: number;
  readonly contentType?: string;
  readonly ifMatch?: string;
  readonly ifNoneMatch?: "*";
}

function normalizePutArguments(
  key: string,
  body: EdgeBucketPutBody,
  options?: EdgeBucketPutOptions,
): NormalizedPutArgs {
  const cleanKey = validateKey(key);
  assertClosedOptions(options, ALLOWED_PUT_OPTIONS, "put");

  const hasIfMatch =
    options !== undefined && Object.hasOwn(options, "ifMatch") && options.ifMatch !== undefined;
  const hasIfNoneMatch =
    options !== undefined &&
    Object.hasOwn(options, "ifNoneMatch") &&
    options.ifNoneMatch !== undefined;
  if (hasIfMatch && hasIfNoneMatch) {
    throw new TypeError("put options ifMatch and ifNoneMatch are mutually exclusive");
  }

  let contentType: string | undefined;
  if (options !== undefined && Object.hasOwn(options, "contentType")) {
    contentType = validateBoundedString(
      options.contentType,
      EDGE_BUCKET_LIMITS.maxContentTypeChars,
      "contentType",
    );
  }
  let ifMatch: string | undefined;
  if (options !== undefined && Object.hasOwn(options, "ifMatch")) {
    ifMatch = validateBoundedString(options.ifMatch, EDGE_BUCKET_LIMITS.maxEtagChars, "ifMatch");
  }
  let ifNoneMatch: "*" | undefined;
  if (options !== undefined && Object.hasOwn(options, "ifNoneMatch")) {
    if (options.ifNoneMatch !== "*") {
      throw new TypeError('put option ifNoneMatch must be "*"');
    }
    ifNoneMatch = "*";
  }

  let declaredLength: number | undefined;
  if (options !== undefined && Object.hasOwn(options, "contentLength")) {
    const rawLen = (options as Record<string, unknown>).contentLength;
    if (typeof rawLen !== "number") {
      throw new TypeError("put option contentLength must be a number");
    }
    if (!Number.isSafeInteger(rawLen) || rawLen < 0 || rawLen > EDGE_BUCKET_LIMITS.maxObjectBytes) {
      throw new EdgeBucketError(
        "invalid_body",
        "contentLength must be a non-negative safe integer within object limits",
      );
    }
    if (rawLen > EDGE_BUCKET_LIMITS.maxSinglePutBytes) {
      throw new EdgeBucketError(
        "value_too_large",
        `Single put exceeds ${EDGE_BUCKET_LIMITS.maxSinglePutBytes} bytes`,
      );
    }
    declaredLength = rawLen;
  }

  if (body instanceof ReadableStream) {
    return {
      key: cleanKey,
      body,
      declaredLength,
      contentType,
      ifMatch,
      ifNoneMatch,
    };
  }

  let exactBuffer: ArrayBuffer;
  if (body instanceof Uint8Array) {
    exactBuffer = toExactArrayBuffer(body);
  } else if (body instanceof ArrayBuffer) {
    exactBuffer = body.slice(0);
  } else if (typeof body === "string") {
    exactBuffer = toExactArrayBuffer(textEncoder.encode(body));
  } else {
    throw new TypeError(
      "Object bucket put() body must be Uint8Array, ArrayBuffer, string, or ReadableStream<Uint8Array>",
    );
  }

  const actualLength = exactBuffer.byteLength;
  if (declaredLength !== undefined && declaredLength !== actualLength) {
    throw new EdgeBucketError(
      "invalid_body",
      `contentLength (${declaredLength}) does not match body byte length (${actualLength})`,
    );
  }
  if (actualLength > EDGE_BUCKET_LIMITS.maxSinglePutBytes) {
    throw new EdgeBucketError(
      "value_too_large",
      `Single put exceeds ${EDGE_BUCKET_LIMITS.maxSinglePutBytes} bytes`,
    );
  }

  return {
    key: cleanKey,
    body: exactBuffer,
    knownLength: actualLength,
    declaredLength,
    contentType,
    ifMatch,
    ifNoneMatch,
  };
}

/**
 * Incrementally reads a ReadableStream<Uint8Array> with strict chunk type checking,
 * max byte enforcement, and optional exact contentLength verification.
 */
async function readBoundedStreamToBuffer(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
  declaredLength?: number,
): Promise<ArrayBuffer> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) {
        await reader.cancel().catch(() => {});
        throw new EdgeBucketError("invalid_body", "ReadableStream yielded a non-Uint8Array chunk");
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new EdgeBucketError("value_too_large", `Stream body exceeds ${maxBytes} bytes`);
      }
      if (declaredLength !== undefined && total > declaredLength) {
        await reader.cancel().catch(() => {});
        throw new EdgeBucketError(
          "invalid_body",
          `ReadableStream exceeded declared contentLength (${declaredLength})`,
        );
      }
      chunks.push(value.slice());
    }
  } catch (err) {
    if (err instanceof EdgeBucketError) throw err;
    throw new EdgeBucketError("backend_unavailable", "Failed to read body stream");
  } finally {
    reader.releaseLock();
  }

  if (declaredLength !== undefined && total !== declaredLength) {
    throw new EdgeBucketError(
      "invalid_body",
      `ReadableStream delivered ${total} bytes, expected ${declaredLength}`,
    );
  }

  const out = new ArrayBuffer(total);
  const view = new Uint8Array(out);
  let offset = 0;
  for (const c of chunks) {
    view.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function normalizeGetOptions(options?: EdgeBucketGetOptions): {
  ifMatch?: string;
  ifNoneMatch?: string;
  range?: EdgeBucketRange;
} {
  assertClosedOptions(options, ALLOWED_GET_OPTIONS, "get");
  if (!options) return {};

  const hasIfMatch = Object.hasOwn(options, "ifMatch") && options.ifMatch !== undefined;
  const hasIfNoneMatch = Object.hasOwn(options, "ifNoneMatch") && options.ifNoneMatch !== undefined;
  if (hasIfMatch && hasIfNoneMatch) {
    throw new TypeError("get options ifMatch and ifNoneMatch are mutually exclusive");
  }

  const out: { ifMatch?: string; ifNoneMatch?: string; range?: EdgeBucketRange } = {};
  if (Object.hasOwn(options, "ifMatch")) {
    out.ifMatch = validateBoundedString(
      options.ifMatch,
      EDGE_BUCKET_LIMITS.maxEtagChars,
      "ifMatch",
    );
  }
  if (Object.hasOwn(options, "ifNoneMatch")) {
    out.ifNoneMatch = validateBoundedString(
      options.ifNoneMatch,
      EDGE_BUCKET_LIMITS.maxEtagChars,
      "ifNoneMatch",
    );
  }
  if (Object.hasOwn(options, "range")) {
    out.range = validateRange(options.range);
  }
  return out;
}

function normalizeListOptions(options?: EdgeBucketListOptions): {
  prefix?: string;
  cursor?: string;
  delimiter?: string;
  limit?: number;
} {
  assertClosedOptions(options, ALLOWED_LIST_OPTIONS, "list");
  if (!options) return {};
  const out: { prefix?: string; cursor?: string; delimiter?: string; limit?: number } = {};
  if (Object.hasOwn(options, "prefix")) {
    if (typeof options.prefix !== "string") {
      throw new TypeError("list prefix must be a string");
    }
    if (textEncoder.encode(options.prefix).byteLength > EDGE_BUCKET_LIMITS.maxKeyBytes) {
      throw new TypeError(`list prefix exceeds ${EDGE_BUCKET_LIMITS.maxKeyBytes} UTF-8 bytes`);
    }
    out.prefix = options.prefix;
  }
  if (Object.hasOwn(options, "cursor")) {
    out.cursor = validateBoundedString(options.cursor, EDGE_BUCKET_LIMITS.maxCursorChars, "cursor");
  }
  if (Object.hasOwn(options, "delimiter")) {
    out.delimiter = validateBoundedString(
      options.delimiter,
      EDGE_BUCKET_LIMITS.maxDelimiterChars,
      "delimiter",
    );
  }
  if (Object.hasOwn(options, "limit")) {
    if (
      typeof options.limit !== "number" ||
      !Number.isSafeInteger(options.limit) ||
      options.limit < 1 ||
      options.limit > EDGE_BUCKET_LIMITS.maxListPageObjects
    ) {
      throw new TypeError(
        `list limit must be an integer in 1..${EDGE_BUCKET_LIMITS.maxListPageObjects}`,
      );
    }
    out.limit = options.limit;
  }
  return out;
}

function isR2RangeNotSatisfiableError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  if (err.name === "range_not_satisfiable") return true;
  const msg = err.message.toLowerCase();
  return (
    msg.includes("10039") ||
    msg.includes("range is not satisfiable") ||
    msg.includes("range not satisfiable")
  );
}

function extractR2RawEtag(obj: R2ObjectLike | null | undefined): string {
  if (!obj) return "";
  if (typeof obj.etag === "string" && obj.etag.length > 0) return obj.etag;
  if (typeof obj.httpEtag === "string" && obj.httpEtag.length > 0) {
    return obj.httpEtag.replace(/^W\//u, "").replace(/^"|"$/gu, "");
  }
  return "";
}

/**
 * Creates a unified `EdgeBucketClient` by auto-detecting Takoform Edge
 * `ObjectBucket/1.0.0` vs Cloudflare R2 bindings.
 */
export function createEdgeBucketClient(binding: AnyBucketBinding): EdgeBucketClient {
  if (isEdgeObjectBucketBinding(binding)) {
    const client: EdgeBucketClient = {
      runtime: "edge-v1",
      async head(key: string): Promise<EdgeBucketHead | null> {
        const cleanKey = validateKey(key);
        try {
          return await binding.head(cleanKey);
        } catch (err) {
          if (err instanceof Error && err.name === "not_found") {
            return null;
          }
          throw err;
        }
      },
      async get(key: string, options?: EdgeBucketGetOptions): Promise<EdgeBucketObject | null> {
        const cleanKey = validateKey(key);
        const cleanOpts = normalizeGetOptions(options);
        const hasOpts = Object.keys(cleanOpts).length > 0;
        const obj = hasOpts ? await binding.get(cleanKey, cleanOpts) : await binding.get(cleanKey);
        if (!obj) return null;
        return wrapBucketObject({
          body: obj.body,
          etag: obj.etag,
          size: obj.size,
          partial: obj.partial ?? Boolean(cleanOpts.range),
          range: obj.range,
          contentType: obj.contentType,
        });
      },
      async getBytes(key: string, options?: EdgeBucketGetOptions): Promise<Uint8Array | null> {
        const obj = await client.get(key, options);
        return obj ? obj.bytes() : null;
      },
      async getText(key: string, options?: EdgeBucketGetOptions): Promise<string | null> {
        const obj = await client.get(key, options);
        return obj ? obj.text() : null;
      },
      async put(
        key: string,
        body: EdgeBucketPutBody,
        options?: EdgeBucketPutOptions,
      ): Promise<EdgeBucketPutResult> {
        const norm = normalizePutArguments(key, body, options);
        const edgeOpts: {
          contentLength?: number;
          contentType?: string;
          ifMatch?: string;
          ifNoneMatch?: "*";
        } = {};
        if (norm.declaredLength !== undefined) {
          edgeOpts.contentLength = norm.declaredLength;
        } else if (norm.knownLength !== undefined) {
          edgeOpts.contentLength = norm.knownLength;
        }
        if (norm.contentType !== undefined) edgeOpts.contentType = norm.contentType;
        if (norm.ifMatch !== undefined) edgeOpts.ifMatch = norm.ifMatch;
        if (norm.ifNoneMatch !== undefined) edgeOpts.ifNoneMatch = norm.ifNoneMatch;
        return Object.keys(edgeOpts).length > 0
          ? binding.put(norm.key, norm.body, edgeOpts)
          : binding.put(norm.key, norm.body);
      },
      async delete(key: string): Promise<void> {
        const cleanKey = validateKey(key);
        await binding.delete(cleanKey);
      },
      async list(options?: EdgeBucketListOptions): Promise<EdgeBucketListResult> {
        const cleanOpts = normalizeListOptions(options);
        const hasOpts = Object.keys(cleanOpts).length > 0;
        const page = hasOpts ? await binding.list(cleanOpts) : await binding.list();
        return {
          objects: page.objects,
          prefixes: page.prefixes ?? [],
          truncated: page.truncated,
          ...(page.cursor !== undefined ? { cursor: page.cursor } : {}),
        };
      },
    };
    return client;
  }

  const r2 = binding as Partial<R2BucketLike> | null | undefined;
  if (
    !r2 ||
    typeof r2 !== "object" ||
    typeof r2.get !== "function" ||
    typeof r2.put !== "function" ||
    typeof r2.delete !== "function"
  ) {
    throw new TypeError(
      "Invalid object bucket binding: expected Takoform Edge ObjectBucket/1.0.0 or Cloudflare R2",
    );
  }

  const client: EdgeBucketClient = {
    runtime: "r2",
    async head(key: string): Promise<EdgeBucketHead | null> {
      const cleanKey = validateKey(key);
      if (typeof r2.head !== "function") {
        throw new TypeError("R2 binding does not implement head()");
      }
      const res = await r2.head(cleanKey);
      if (!res) return null;
      return {
        etag: extractR2RawEtag(res),
        size: res.size ?? 0,
        ...(res.httpMetadata?.contentType ? { contentType: res.httpMetadata.contentType } : {}),
        ...(res.uploaded instanceof Date ? { uploadedAtMillis: res.uploaded.getTime() } : {}),
      };
    },
    async get(key: string, options?: EdgeBucketGetOptions): Promise<EdgeBucketObject | null> {
      const cleanKey = validateKey(key);
      const cleanOpts = normalizeGetOptions(options);
      const r2Opts: {
        onlyIf?: { etagMatches?: string; etagDoesNotMatch?: string };
        range?: { offset: number; length?: number };
      } = {};
      if (cleanOpts.ifMatch !== undefined || cleanOpts.ifNoneMatch !== undefined) {
        r2Opts.onlyIf = {
          ...(cleanOpts.ifMatch !== undefined ? { etagMatches: cleanOpts.ifMatch } : {}),
          ...(cleanOpts.ifNoneMatch !== undefined
            ? { etagDoesNotMatch: cleanOpts.ifNoneMatch }
            : {}),
        };
      }
      if (cleanOpts.range !== undefined) {
        r2Opts.range = cleanOpts.range;
      }

      let obj: R2ObjectLike | null;
      try {
        obj =
          Object.keys(r2Opts).length > 0
            ? await r2.get!(cleanKey, r2Opts)
            : await r2.get!(cleanKey);
      } catch (err) {
        if (cleanOpts.range && isR2RangeNotSatisfiableError(err)) {
          throw new EdgeBucketError(
            "range_not_satisfiable",
            "Requested byte range is out of bounds",
          );
        }
        throw err;
      }
      if (!obj) return null;

      // R2 signals a failed conditional get by returning metadata with no body.
      if (!obj.body && typeof obj.arrayBuffer !== "function") {
        if (cleanOpts.ifMatch !== undefined || cleanOpts.ifNoneMatch !== undefined) {
          throw new EdgeBucketError("precondition_failed", "Object get precondition failed");
        }
        return null;
      }

      const size = obj.size ?? 0;
      if (cleanOpts.range && cleanOpts.range.offset >= size) {
        throw new EdgeBucketError("range_not_satisfiable", "Requested byte range is out of bounds");
      }

      const stream: ReadableStream<Uint8Array> =
        obj.body ??
        new ReadableStream<Uint8Array>({
          async start(controller) {
            try {
              const ab = await obj.arrayBuffer!();
              if (ab.byteLength > 0) {
                controller.enqueue(new Uint8Array(ab));
              }
              controller.close();
            } catch (err) {
              controller.error(err);
            }
          },
        });

      const resolvedRange: EdgeBucketRange | undefined = cleanOpts.range
        ? {
            offset: cleanOpts.range.offset,
            length:
              cleanOpts.range.length !== undefined
                ? Math.min(cleanOpts.range.length, Math.max(0, size - cleanOpts.range.offset))
                : Math.max(0, size - cleanOpts.range.offset),
          }
        : undefined;

      return wrapBucketObject({
        body: stream,
        etag: extractR2RawEtag(obj),
        size,
        partial: Boolean(cleanOpts.range),
        range: resolvedRange,
        contentType: obj.httpMetadata?.contentType,
      });
    },
    async getBytes(key: string, options?: EdgeBucketGetOptions): Promise<Uint8Array | null> {
      const obj = await client.get(key, options);
      return obj ? obj.bytes() : null;
    },
    async getText(key: string, options?: EdgeBucketGetOptions): Promise<string | null> {
      const obj = await client.get(key, options);
      return obj ? obj.text() : null;
    },
    async put(
      key: string,
      body: EdgeBucketPutBody,
      options?: EdgeBucketPutOptions,
    ): Promise<EdgeBucketPutResult> {
      const norm = normalizePutArguments(key, body, options);
      // Cloudflare R2 rejects arbitrary unknown-length Web ReadableStreams without
      // a runtime-specific FixedLengthStream; materialize bounded streams into ArrayBuffer
      // so R2 single-put behaves portably without Cloudflare-only globals.
      const uploadBuffer: ArrayBuffer =
        norm.body instanceof ReadableStream
          ? await readBoundedStreamToBuffer(
              norm.body,
              EDGE_BUCKET_LIMITS.maxSinglePutBytes,
              norm.declaredLength,
            )
          : norm.body;

      const r2Opts: {
        httpMetadata?: { contentType?: string };
        onlyIf?: { etagMatches?: string; etagDoesNotMatch?: string };
      } = {};
      if (norm.contentType !== undefined) {
        r2Opts.httpMetadata = { contentType: norm.contentType };
      }
      if (norm.ifMatch !== undefined || norm.ifNoneMatch !== undefined) {
        r2Opts.onlyIf = {
          ...(norm.ifMatch !== undefined ? { etagMatches: norm.ifMatch } : {}),
          ...(norm.ifNoneMatch !== undefined ? { etagDoesNotMatch: norm.ifNoneMatch } : {}),
        };
      }
      const res =
        Object.keys(r2Opts).length > 0
          ? await r2.put!(norm.key, uploadBuffer, r2Opts)
          : await r2.put!(norm.key, uploadBuffer);

      if (res === null && (norm.ifMatch !== undefined || norm.ifNoneMatch !== undefined)) {
        throw new EdgeBucketError("precondition_failed", "Object put precondition failed");
      }

      return {
        etag: extractR2RawEtag(res ?? undefined),
        size: res?.size ?? uploadBuffer.byteLength,
      };
    },
    async delete(key: string): Promise<void> {
      const cleanKey = validateKey(key);
      await r2.delete!(cleanKey);
    },
    async list(options?: EdgeBucketListOptions): Promise<EdgeBucketListResult> {
      if (typeof r2.list !== "function") {
        throw new TypeError("R2 binding does not implement list()");
      }
      const cleanOpts = normalizeListOptions(options);
      const r2Opts = {
        ...cleanOpts,
        limit: cleanOpts.limit ?? EDGE_BUCKET_LIMITS.defaultListLimit,
      };
      const res = await r2.list(r2Opts);
      return {
        objects: res.objects.map((o) => ({
          key: o.key ?? "",
          etag: extractR2RawEtag(o),
          size: o.size ?? 0,
          ...(o.uploaded instanceof Date ? { uploadedAtMillis: o.uploaded.getTime() } : {}),
        })),
        prefixes: res.delimitedPrefixes ?? [],
        truncated: res.truncated,
        ...(res.cursor !== undefined ? { cursor: res.cursor } : {}),
      };
    },
  };

  return client;
}
