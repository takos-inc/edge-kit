/**
 * Strict conformance mocks for testing Takoform Edge 1.0.0 & Takosumi v2.6 apps:
 * - `createMockEdgeSqlite` / `createMockEdgeSqliteFromDriver`: Edge SQLiteDatabase/1.0.0 mock
 *   (NO `prepare()`, rollback-only `query()`, 1..100 stmt `transaction()`, placeholder & duplicate-column
 *   checks, CTE DML write counts, pre-commit envelope limits, `-0 -> +0` normalization)
 * - `createMockD1Database` / `createMockD1DatabaseFromDriver`: Cloudflare D1 mock
 *   (JS byte-array `number[]` BLOB wire shape, 100-param cap, atomic `batch()`)
 * - `createMockEdgeBucket`: Edge ObjectBucket/1.0.0 mock (EOF-counted streams, closed options,
 *   mutually-exclusive validators, atomic conditional writes, range reads, list limit=100, multipart, fault hooks)
 * - `createMockR2Bucket`: Cloudflare R2 mock (raw `etag` vs quoted `httpEtag`, `workerd` `onlyIf`,
 *   R2 `(10039)` range errors, combined list pagination, known-length stream restriction)
 * - `createMockInterfaceOAuthFetch`: Takosumi `/oauth/userinfo` fetch interceptor
 */

import type { TakosumiInterfaceEvidence } from "./auth.js";
import {
  EDGE_BUCKET_LIMITS,
  EdgeBucketError,
  type EdgeBucketHead,
  type EdgeBucketListItem,
  type EdgeObjectBucketV1Binding,
  type R2BucketLike,
  type R2ObjectLike,
} from "./bucket.js";
import {
  type D1DatabaseLike,
  type D1PreparedStatementLike,
  EDGE_SQL_LIMITS,
  EdgeSqlError,
  type EdgeSqlValue,
  type EdgeSqliteV1Binding,
  decodeSqlBlob,
  normalizeEdgeSqlParams,
  normalizeEdgeSqlValue,
  validateSqlResultEnvelope,
  validateSqlText,
} from "./sqlite.js";

const textEncoder = new TextEncoder();

// ---------------------------------------------------------------------------
// SQLite Driver Interface & SQL Lexer Helpers
// ---------------------------------------------------------------------------

export interface SqlitePreparedStatementLike {
  readonly columnNames?: readonly string[];
  all(...params: unknown[]): unknown[];
  get(...params: unknown[]): unknown;
  run(...params: unknown[]): { changes: number };
}

export interface SqliteDriverLike {
  exec(sql: string): unknown;
  query(sql: string): SqlitePreparedStatementLike;
  close(): void;
}

export interface MockEdgeSqliteOptions {
  /** Optional DDL/seed SQL applied during initialization before runtime guards activate. */
  readonly schemaSql?: string;
  /** Optional custom SQLite driver (defaults to in-memory `bun:sqlite`). */
  readonly driver?: SqliteDriverLike;
}

export interface MockEdgeSqlite {
  readonly db: EdgeSqliteV1Binding;
  readonly raw: SqliteDriverLike;
  readonly close: () => void;
}

export interface MockD1Database {
  readonly db: D1DatabaseLike;
  readonly raw: SqliteDriverLike;
  readonly close: () => void;
}

const FORBIDDEN_TX_KEYWORDS = new Set([
  "BEGIN",
  "COMMIT",
  "END",
  "ROLLBACK",
  "SAVEPOINT",
  "RELEASE",
]);

const FORBIDDEN_ADMIN_AND_DDL_KEYWORDS = new Set([
  "CREATE",
  "ALTER",
  "DROP",
  "ATTACH",
  "DETACH",
  "VACUUM",
  "PRAGMA",
  "REINDEX",
]);

const FORBIDDEN_CATALOG_IDENTIFIERS = new Set([
  "SQLITE_MASTER",
  "SQLITE_SCHEMA",
  "SQLITE_TEMP_MASTER",
  "SQLITE_TEMP_SCHEMA",
  "LOAD_EXTENSION",
]);

const DML_KEYWORDS = new Set(["INSERT", "UPDATE", "DELETE", "REPLACE"]);
const ALLOWED_STATEMENT_KEYS = new Set(["sql", "params"]);

interface SqlInspection {
  readonly firstKeyword: string;
  readonly hasMultipleStatements: boolean;
  readonly hasDml: boolean;
  readonly hasForbiddenCatalog: boolean;
  readonly hasNamedPlaceholder: boolean;
  readonly unnamedPlaceholders: number;
  readonly numberedPlaceholders: Set<number>;
}

function isIdentStart(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code >= 0x80;
}

function isIdentContinue(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return isIdentStart(ch) || (code >= 48 && code <= 57) || code === 36;
}

function inspectSqlStatement(sql: string): SqlInspection {
  let i = 0;
  const len = sql.length;
  let firstKeyword = "";
  let sawSemicolon = false;
  let hasMultipleStatements = false;
  let hasDml = false;
  let hasForbiddenCatalog = false;
  let hasNamedPlaceholder = false;
  let unnamedPlaceholders = 0;
  const numberedPlaceholders = new Set<number>();

  while (i < len) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (/\s/u.test(ch)) {
      i++;
      continue;
    }

    if (ch === "-" && next === "-") {
      i += 2;
      while (i < len && sql[i] !== "\n") i++;
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < len && !(sql[i] === "*" && sql[i + 1] === "/")) i++;
      i += 2;
      continue;
    }

    if (ch === ";") {
      sawSemicolon = true;
      i++;
      continue;
    }

    if (sawSemicolon) {
      hasMultipleStatements = true;
      break;
    }

    // String literals: '...'
    if (ch === "'") {
      i++;
      while (i < len) {
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Quoted identifiers: "...", `...`, [...]
    if (ch === '"' || ch === "`") {
      const quote = ch;
      const start = i + 1;
      i++;
      while (i < len) {
        if (sql[i] === quote) {
          if (sql[i + 1] === quote) {
            i += 2;
            continue;
          }
          const ident = sql
            .slice(start, i)
            .replaceAll(quote + quote, quote)
            .toUpperCase();
          if (FORBIDDEN_CATALOG_IDENTIFIERS.has(ident)) hasForbiddenCatalog = true;
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === "[") {
      const start = i + 1;
      i++;
      while (i < len && sql[i] !== "]") i++;
      const ident = sql.slice(start, i).toUpperCase();
      if (FORBIDDEN_CATALOG_IDENTIFIERS.has(ident)) hasForbiddenCatalog = true;
      i++;
      continue;
    }

    // Positional placeholders: `?` or `?N`
    if (ch === "?") {
      i++;
      const numStart = i;
      while (i < len && sql[i]! >= "0" && sql[i]! <= "9") i++;
      if (i > numStart) {
        const num = Number(sql.slice(numStart, i));
        numberedPlaceholders.add(num);
      } else {
        unnamedPlaceholders++;
      }
      continue;
    }

    // Named placeholders: `:name`, `@name`, `$name`
    if ((ch === ":" || ch === "@" || ch === "$") && next && isIdentStart(next)) {
      hasNamedPlaceholder = true;
      i++;
      while (i < len && isIdentContinue(sql[i]!)) i++;
      continue;
    }

    if (isIdentStart(ch)) {
      const start = i;
      i++;
      while (i < len && isIdentContinue(sql[i]!)) i++;
      const word = sql.slice(start, i).toUpperCase();
      if (!firstKeyword) firstKeyword = word;
      if (DML_KEYWORDS.has(word)) hasDml = true;
      if (FORBIDDEN_CATALOG_IDENTIFIERS.has(word)) hasForbiddenCatalog = true;
      continue;
    }

    i++;
  }

  return {
    firstKeyword,
    hasMultipleStatements,
    hasDml,
    hasForbiddenCatalog,
    hasNamedPlaceholder,
    unnamedPlaceholders,
    numberedPlaceholders,
  };
}

function validatePlaceholders(inspected: SqlInspection, paramCount: number): void {
  if (inspected.hasNamedPlaceholder) {
    throw new EdgeSqlError("sql_error", "Named SQL placeholders (:name/@name/$name) are forbidden");
  }
  const hasUnnamed = inspected.unnamedPlaceholders > 0;
  const hasNumbered = inspected.numberedPlaceholders.size > 0;
  if (hasUnnamed && hasNumbered) {
    throw new EdgeSqlError("sql_error", "Cannot mix ? and ?N placeholders in one SQL statement");
  }
  if (hasUnnamed) {
    if (paramCount !== inspected.unnamedPlaceholders) {
      throw new EdgeSqlError(
        "sql_error",
        `SQL parameter count mismatch: expected ${inspected.unnamedPlaceholders}, got ${paramCount}`,
      );
    }
    return;
  }
  if (hasNumbered) {
    let maxIdx = 0;
    for (const idx of inspected.numberedPlaceholders) {
      if (!Number.isSafeInteger(idx) || idx < 1) {
        throw new EdgeSqlError("sql_error", `Invalid placeholder index ?${idx}`);
      }
      if (idx > maxIdx) maxIdx = idx;
    }
    for (let k = 1; k <= maxIdx; k++) {
      if (!inspected.numberedPlaceholders.has(k)) {
        throw new EdgeSqlError("sql_error", `Gap in positional placeholders: missing ?${k}`);
      }
    }
    if (paramCount !== maxIdx) {
      throw new EdgeSqlError(
        "sql_error",
        `SQL parameter count mismatch: expected ${maxIdx}, got ${paramCount}`,
      );
    }
    return;
  }
  if (paramCount > 0) {
    throw new EdgeSqlError(
      "sql_error",
      `SQL parameter count mismatch: expected 0, got ${paramCount}`,
    );
  }
}

function toRawSqliteParam(value: EdgeSqlValue): null | number | string | Uint8Array {
  const normalized = normalizeEdgeSqlValue(value);
  if (normalized !== null && typeof normalized === "object") {
    return decodeSqlBlob(normalized);
  }
  return normalized;
}

function readDirectChanges(raw: SqliteDriverLike): number {
  const row = raw.query("SELECT changes() AS c").get() as { c?: number | bigint } | null;
  return Number(row?.c ?? 0);
}

async function openBunMemorySqlite(): Promise<SqliteDriverLike> {
  const specifier = "bun:sqlite";
  try {
    const mod = (await import(specifier)) as {
      Database: new (
        filename: string,
        options?: { strict?: boolean; safeIntegers?: boolean },
      ) => SqliteDriverLike;
    };
    return new mod.Database(":memory:", { safeIntegers: true });
  } catch (err) {
    throw new Error(
      `Unable to load bun:sqlite. Run under Bun or pass a custom \`driver\` to createMockEdgeSqlite/createMockD1Database. (${err instanceof Error ? err.message : String(err)})`,
    );
  }
}

function isPlainObj(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Synchronously wraps an existing SQLite driver with a strict Takoform Edge
 * `SQLiteDatabase/1.0.0` conformance mock.
 */
export function createMockEdgeSqliteFromDriver(
  raw: SqliteDriverLike,
  options?: { readonly schemaSql?: string },
): MockEdgeSqlite {
  raw.exec("PRAGMA foreign_keys = ON;");
  if (options?.schemaSql && options.schemaSql.trim().length > 0) {
    raw.exec(options.schemaSql);
  }

  const runSingle = (
    sql: string,
    params?: EdgeSqlValue[],
  ): { rows: Record<string, EdgeSqlValue>[]; rowsWritten: number } => {
    const cleanSql = validateSqlText(sql);
    const cleanParams = normalizeEdgeSqlParams(params);
    const inspected = inspectSqlStatement(cleanSql);

    if (!inspected.firstKeyword) {
      throw new EdgeSqlError("sql_error", "SQL statement is empty or comment-only");
    }
    if (inspected.hasMultipleStatements) {
      throw new EdgeSqlError("sql_error", "Multiple SQL statements are forbidden in one call");
    }
    if (FORBIDDEN_TX_KEYWORDS.has(inspected.firstKeyword)) {
      throw new EdgeSqlError(
        "sql_error",
        `Transaction-control SQL (${inspected.firstKeyword}) is forbidden`,
      );
    }
    if (FORBIDDEN_ADMIN_AND_DDL_KEYWORDS.has(inspected.firstKeyword)) {
      throw new EdgeSqlError(
        "sql_error",
        `Forbidden runtime SQL statement (${inspected.firstKeyword})`,
      );
    }
    if (inspected.hasForbiddenCatalog) {
      throw new EdgeSqlError(
        "sql_error",
        "Access to SQLite system catalogs/extensions is forbidden",
      );
    }

    validatePlaceholders(inspected, cleanParams.length);
    const bound = cleanParams.map(toRawSqliteParam);

    try {
      const prepared = raw.query(cleanSql);
      const colNames = prepared.columnNames;
      if (colNames && colNames.length > 0) {
        if (new Set(colNames).size !== colNames.length) {
          throw new EdgeSqlError("sql_error", "Duplicate result column names are forbidden");
        }
        const rawRows = prepared.all(...bound);
        const rowsWritten = inspected.hasDml ? readDirectChanges(raw) : 0;
        return validateSqlResultEnvelope(rawRows, rowsWritten, false);
      }

      const info = prepared.run(...bound);
      const rowsWritten = inspected.hasDml ? Number(info.changes ?? 0) : 0;
      return validateSqlResultEnvelope([], rowsWritten, false);
    } catch (err) {
      if (err instanceof EdgeSqlError || err instanceof TypeError) throw err;
      throw new EdgeSqlError("sql_error", err instanceof Error ? err.message : "SQL error");
    }
  };

  // Deliberately exposes ONLY `query`, `execute`, `transaction` (NO `prepare()`!).
  const db: EdgeSqliteV1Binding = {
    async query(sql: string, params?: EdgeSqlValue[], ...extra: unknown[]) {
      if (extra.length > 0) {
        throw new TypeError("Edge SQLite query() accepts at most 2 arguments");
      }
      // Validate JS input shape BEFORE touching transaction state
      validateSqlText(sql);
      normalizeEdgeSqlParams(params);

      // Takoform Edge SQLiteDatabase/1.0.0: query() ALWAYS runs in a rolled-back transaction!
      raw.exec("BEGIN;");
      try {
        const res = runSingle(sql, params);
        raw.exec("ROLLBACK;");
        return { rows: res.rows, rowsWritten: 0 as const };
      } catch (err) {
        try {
          raw.exec("ROLLBACK;");
        } catch {
          // ignore secondary rollback failure
        }
        throw err;
      }
    },

    async execute(sql: string, params?: EdgeSqlValue[], ...extra: unknown[]) {
      if (extra.length > 0) {
        throw new TypeError("Edge SQLite execute() accepts at most 2 arguments");
      }
      validateSqlText(sql);
      normalizeEdgeSqlParams(params);

      raw.exec("BEGIN IMMEDIATE;");
      try {
        const res = runSingle(sql, params);
        raw.exec("COMMIT;");
        return res;
      } catch (err) {
        try {
          raw.exec("ROLLBACK;");
        } catch {
          // ignore secondary rollback failure
        }
        throw err;
      }
    },

    async transaction(statements: { sql: string; params?: EdgeSqlValue[] }[], ...extra: unknown[]) {
      if (extra.length > 0) {
        throw new TypeError("Edge SQLite transaction() accepts exactly 1 argument");
      }
      if (
        !Array.isArray(statements) ||
        statements.length < 1 ||
        statements.length > EDGE_SQL_LIMITS.maxStatementsPerTransaction
      ) {
        throw new TypeError(
          `Edge SQLite transaction requires 1..${EDGE_SQL_LIMITS.maxStatementsPerTransaction} statements`,
        );
      }

      // Validate every closed Statement shape & dense array BEFORE beginning transaction
      const validatedStmts: { sql: string; params: EdgeSqlValue[] }[] = new Array(
        statements.length,
      );
      for (let i = 0; i < statements.length; i++) {
        if (!Object.hasOwn(statements, i)) {
          throw new TypeError(`Sparse statements array at index ${i}`);
        }
        const stmt = statements[i];
        if (!isPlainObj(stmt)) {
          throw new TypeError("Transaction statement must be a plain object");
        }
        for (const k of Object.keys(stmt)) {
          if (!ALLOWED_STATEMENT_KEYS.has(k)) {
            throw new TypeError(`Unknown transaction statement key "${k}"`);
          }
        }
        if (!Object.hasOwn(stmt, "sql")) {
          throw new TypeError("Transaction statement missing required sql property");
        }
        const cleanSql = validateSqlText(stmt.sql);
        const cleanParams = Object.hasOwn(stmt, "params")
          ? normalizeEdgeSqlParams(stmt.params as EdgeSqlValue[] | undefined)
          : [];
        validatedStmts[i] = { sql: cleanSql, params: cleanParams };
      }

      raw.exec("BEGIN IMMEDIATE;");
      try {
        const results: { rows: Record<string, EdgeSqlValue>[]; rowsWritten: number }[] = [];
        for (const stmt of validatedStmts) {
          results.push(runSingle(stmt.sql, stmt.params));
        }
        const combinedBytes = textEncoder.encode(JSON.stringify({ results })).byteLength;
        if (combinedBytes > EDGE_SQL_LIMITS.maxResultBytesPerCall) {
          throw new EdgeSqlError(
            "sql_error",
            `Edge SQLite transaction output exceeds ${EDGE_SQL_LIMITS.maxResultBytesPerCall} bytes`,
          );
        }
        raw.exec("COMMIT;");
        return { results };
      } catch (err) {
        try {
          raw.exec("ROLLBACK;");
        } catch {
          // ignore secondary rollback failure
        }
        throw err;
      }
    },
  };

  return { db, raw, close: () => raw.close() };
}

/**
 * Creates a strict Takoform Edge `SQLiteDatabase/1.0.0` conformance mock backed
 * by in-memory `bun:sqlite` (or a supplied custom `driver`).
 */
export async function createMockEdgeSqlite(
  options?: MockEdgeSqliteOptions,
): Promise<MockEdgeSqlite> {
  const raw = options?.driver ?? (await openBunMemorySqlite());
  return createMockEdgeSqliteFromDriver(raw, { schemaSql: options?.schemaSql });
}

// ---------------------------------------------------------------------------
// Cloudflare D1 Conformance Mock
// ---------------------------------------------------------------------------

interface InternalD1Stmt extends D1PreparedStatementLike {
  readonly __sql: string;
  readonly __bound: unknown[];
}

/**
 * Converts SQLite driver values to Cloudflare D1's real JS wire representation
 * (notably BLOBs returned as plain `number[]` byte arrays).
 */
function toD1WireValue(val: unknown): unknown {
  if (val instanceof Uint8Array) return Array.from(val);
  if (val instanceof ArrayBuffer) return Array.from(new Uint8Array(val));
  if (ArrayBuffer.isView(val)) {
    return Array.from(new Uint8Array(val.buffer, val.byteOffset, val.byteLength));
  }
  return val;
}

function toD1WireRow<T>(row: unknown): T {
  if (row === null || typeof row !== "object") return row as T;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(row as Record<string, unknown>)) {
    out[k] = toD1WireValue(v);
  }
  return out as T;
}

/**
 * Synchronously wraps an existing SQLite driver as a Cloudflare D1 mock
 * reproducing D1's `number[]` BLOB wire shape, 100 bound params, `PRAGMA foreign_keys = ON`,
 * CTE/DML change counts, and atomic `batch()`.
 */
export function createMockD1DatabaseFromDriver(
  raw: SqliteDriverLike,
  options?: { readonly schemaSql?: string },
): MockD1Database {
  raw.exec("PRAGMA foreign_keys = ON;");
  if (options?.schemaSql && options.schemaSql.trim().length > 0) {
    raw.exec(options.schemaSql);
  }

  const execStmt = <T = Record<string, unknown>>(
    sql: string,
    bound: unknown[],
  ): { results: T[]; changes: number } => {
    const inspected = inspectSqlStatement(sql);
    const prepared = raw.query(sql);
    if (prepared.columnNames && prepared.columnNames.length > 0) {
      const results = prepared.all(...bound).map((r) => toD1WireRow<T>(r));
      const changes = inspected.hasDml ? readDirectChanges(raw) : 0;
      return { results, changes };
    }
    const info = prepared.run(...bound);
    const changes = inspected.hasDml ? Number(info.changes ?? 0) : 0;
    return { results: [], changes };
  };

  const makeStmt = (sql: string, bound: unknown[] = []): InternalD1Stmt => ({
    __sql: sql,
    __bound: bound,
    bind(...values: unknown[]): D1PreparedStatementLike {
      if (values.length > EDGE_SQL_LIMITS.maxBoundParameters) {
        throw new Error(
          `D1_ERROR: too many bound parameters (${values.length} > ${EDGE_SQL_LIMITS.maxBoundParameters})`,
        );
      }
      return makeStmt(sql, values);
    },
    async first<T = Record<string, unknown>>(column?: string): Promise<T | null> {
      const rawRow = raw.query(sql).get(...bound);
      if (!rawRow) return null;
      const wire = toD1WireRow<Record<string, unknown>>(rawRow);
      if (column) return (wire[column] as T) ?? null;
      return wire as T;
    },
    async all<T = Record<string, unknown>>() {
      const { results, changes } = execStmt<T>(sql, bound);
      return { results, success: true, meta: { changes } };
    },
    async run() {
      const { results, changes } = execStmt(sql, bound);
      return { results, success: true, meta: { changes } };
    },
  });

  const db: D1DatabaseLike = {
    prepare(query: string): D1PreparedStatementLike {
      return makeStmt(query);
    },
    async batch<T = Record<string, unknown>>(statements: D1PreparedStatementLike[]) {
      raw.exec("BEGIN IMMEDIATE;");
      try {
        const out: { results: T[]; success: boolean; meta: { changes: number } }[] = [];
        for (const s of statements as InternalD1Stmt[]) {
          const { results, changes } = execStmt<T>(s.__sql, s.__bound);
          out.push({ results, success: true, meta: { changes } });
        }
        raw.exec("COMMIT;");
        return out;
      } catch (err) {
        try {
          raw.exec("ROLLBACK;");
        } catch {
          // ignore
        }
        throw err;
      }
    },
  };

  return { db, raw, close: () => raw.close() };
}

/**
 * Creates a Cloudflare D1 test mock backed by in-memory `bun:sqlite` (or a custom `driver`).
 */
export async function createMockD1Database(
  options?: MockEdgeSqliteOptions,
): Promise<MockD1Database> {
  const raw = options?.driver ?? (await openBunMemorySqlite());
  return createMockD1DatabaseFromDriver(raw, { schemaSql: options?.schemaSql });
}

// ---------------------------------------------------------------------------
// Strict Edge ObjectBucket/1.0.0 Conformance Mock
// ---------------------------------------------------------------------------

interface StoredBucketObject {
  readonly bytes: Uint8Array;
  readonly etag: string;
  readonly contentType?: string;
  readonly uploadedAtMillis: number;
}

interface MultipartUploadState {
  readonly key: string;
  readonly contentType?: string;
  readonly parts: Map<number, { bytes: Uint8Array; etag: string }>;
}

export interface MockEdgeBucketHooks {
  getDelayMs: number;
  failNextGet: boolean;
  failNextPut: boolean;
  failNextDelete: boolean;
}

export interface MockEdgeBucket {
  readonly bucket: EdgeObjectBucketV1Binding;
  readonly store: Map<string, StoredBucketObject>;
  readonly hooks: MockEdgeBucketHooks;
}

const ALLOWED_EDGE_PUT_OPTS = new Set(["contentLength", "contentType", "ifMatch", "ifNoneMatch"]);
const ALLOWED_EDGE_GET_OPTS = new Set(["ifMatch", "ifNoneMatch", "range"]);
const ALLOWED_EDGE_RANGE_OPTS = new Set(["offset", "length"]);
const ALLOWED_EDGE_LIST_OPTS = new Set(["prefix", "cursor", "delimiter", "limit"]);
const ALLOWED_EDGE_CREATE_MP_OPTS = new Set(["contentType"]);
const ALLOWED_EDGE_UPLOAD_PART_OPTS = new Set(["contentLength"]);
const ALLOWED_COMPLETION_PART_KEYS = new Set(["partNumber", "etag"]);
const MIN_NON_FINAL_PART_BYTES = 5_242_880;

function checkClosedOpts(opts: unknown, allowed: ReadonlySet<string>, methodName: string): void {
  if (opts === undefined) return;
  if (!isPlainObj(opts)) {
    throw new TypeError(`Edge ObjectBucket/1.0.0 ${methodName}() options must be a plain object`);
  }
  for (const k of Object.keys(opts)) {
    if (!allowed.has(k)) {
      throw new TypeError(`Edge ObjectBucket/1.0.0 ${methodName}() rejects unknown option "${k}"`);
    }
  }
}

function checkBucketKey(key: unknown): string {
  if (typeof key !== "string") {
    throw new TypeError("Edge ObjectBucket/1.0.0 key must be a string");
  }
  const len = textEncoder.encode(key).byteLength;
  if (len < 1 || len > EDGE_BUCKET_LIMITS.maxKeyBytes) {
    throw new EdgeBucketError(
      "invalid_key",
      `Object key UTF-8 length must be 1..${EDGE_BUCKET_LIMITS.maxKeyBytes} bytes`,
    );
  }
  return key;
}

async function computeSha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function computeStrongEtag(bytes: Uint8Array): Promise<string> {
  return `"${await computeSha256Hex(bytes)}"`;
}

function compareUtf8Lex(a: string, b: string): number {
  const ba = textEncoder.encode(a);
  const bb = textEncoder.encode(b);
  const min = Math.min(ba.byteLength, bb.byteLength);
  for (let i = 0; i < min; i++) {
    if (ba[i]! !== bb[i]!) return ba[i]! - bb[i]!;
  }
  return ba.byteLength - bb.byteLength;
}

function bytesToReadableStream(bytes: Uint8Array): ReadableStream<Uint8Array> {
  const copy = bytes.slice();
  return new ReadableStream<Uint8Array>({
    start(controller) {
      if (copy.byteLength > 0) {
        controller.enqueue(copy);
      }
      controller.close();
    },
  });
}

function validateDeclaredContentLength(
  options: Record<string, unknown> | undefined,
  maxBytes: number,
  overflowCode: "value_too_large" | "invalid_body",
): number | undefined {
  if (!options || !Object.hasOwn(options, "contentLength")) return undefined;
  const raw = options.contentLength;
  if (typeof raw !== "number") {
    throw new TypeError("contentLength must be a number");
  }
  if (!Number.isSafeInteger(raw) || raw < 0 || raw > EDGE_BUCKET_LIMITS.maxObjectBytes) {
    throw new EdgeBucketError(
      "invalid_body",
      "contentLength must be a non-negative safe integer within object limits",
    );
  }
  if (raw > maxBytes) {
    throw new EdgeBucketError(overflowCode, `Declared contentLength exceeds ${maxBytes} bytes`);
  }
  return raw;
}

/**
 * Incrementally stages an Edge ObjectBucket/1.0.0 body (`string | ArrayBuffer | ReadableStream<Uint8Array>`),
 * supporting both declared and undeclared (EOF-counted) streams while validating chunk types & limits.
 */
async function stageEdgeBody(
  body: unknown,
  declaredLength: number | undefined,
  maxBytes: number,
  overflowCode: "value_too_large" | "invalid_body",
): Promise<Uint8Array> {
  if (typeof body === "string") {
    const bytes = textEncoder.encode(body);
    if (bytes.byteLength > maxBytes) {
      throw new EdgeBucketError(overflowCode, `Body exceeds ${maxBytes} bytes`);
    }
    if (declaredLength !== undefined && declaredLength !== bytes.byteLength) {
      throw new EdgeBucketError("invalid_body", "contentLength does not match string byte length");
    }
    return bytes;
  }

  if (body instanceof ArrayBuffer) {
    const bytes = new Uint8Array(body.slice(0));
    if (bytes.byteLength > maxBytes) {
      throw new EdgeBucketError(overflowCode, `Body exceeds ${maxBytes} bytes`);
    }
    if (declaredLength !== undefined && declaredLength !== bytes.byteLength) {
      throw new EdgeBucketError(
        "invalid_body",
        "contentLength does not match ArrayBuffer byte length",
      );
    }
    return bytes;
  }

  if (body instanceof ReadableStream) {
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!(value instanceof Uint8Array)) {
          await reader.cancel().catch(() => {});
          throw new EdgeBucketError("invalid_body", "ReadableStream yielded non-Uint8Array chunk");
        }
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new EdgeBucketError(overflowCode, `Stream exceeded ${maxBytes} bytes`);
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
      throw new EdgeBucketError("backend_unavailable", "Stream read failed before EOF");
    } finally {
      reader.releaseLock();
    }

    if (declaredLength !== undefined && total !== declaredLength) {
      throw new EdgeBucketError(
        "invalid_body",
        `ReadableStream delivered ${total} bytes, expected ${declaredLength}`,
      );
    }

    const combined = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      combined.set(c, offset);
      offset += c.byteLength;
    }
    return combined;
  }

  throw new TypeError(
    "Edge ObjectBucket/1.0.0 body must be string, ArrayBuffer, or ReadableStream<Uint8Array> (TypedArray views are rejected)",
  );
}

/**
 * Creates a strict in-memory Takoform Edge `ObjectBucket/1.0.0` conformance mock.
 */
export function createMockEdgeBucket(): MockEdgeBucket {
  const store = new Map<string, StoredBucketObject>();
  const uploads = new Map<string, MultipartUploadState>();
  const hooks: MockEdgeBucketHooks = {
    getDelayMs: 0,
    failNextGet: false,
    failNextPut: false,
    failNextDelete: false,
  };
  let uploadSeq = 0;

  const bucket: EdgeObjectBucketV1Binding = {
    async head(key: string): Promise<EdgeBucketHead | null> {
      const cleanKey = checkBucketKey(key);
      const entry = store.get(cleanKey);
      if (!entry) return null;
      return {
        etag: entry.etag,
        size: entry.bytes.byteLength,
        ...(entry.contentType !== undefined ? { contentType: entry.contentType } : {}),
        uploadedAtMillis: entry.uploadedAtMillis,
      };
    },

    async get(key, options) {
      const cleanKey = checkBucketKey(key);
      checkClosedOpts(options, ALLOWED_EDGE_GET_OPTS, "get");

      if (
        options !== undefined &&
        Object.hasOwn(options, "ifMatch") &&
        options.ifMatch !== undefined &&
        Object.hasOwn(options, "ifNoneMatch") &&
        options.ifNoneMatch !== undefined
      ) {
        throw new TypeError(
          "Edge ObjectBucket/1.0.0 get() ifMatch and ifNoneMatch are mutually exclusive",
        );
      }

      if (options?.range !== undefined) {
        checkClosedOpts(options.range, ALLOWED_EDGE_RANGE_OPTS, "get.range");
        if (
          typeof options.range.offset !== "number" ||
          !Number.isSafeInteger(options.range.offset) ||
          options.range.offset < 0
        ) {
          throw new TypeError("get range.offset must be a non-negative safe integer");
        }
        if (
          Object.hasOwn(options.range, "length") &&
          (typeof options.range.length !== "number" ||
            !Number.isSafeInteger(options.range.length) ||
            options.range.length < 1)
        ) {
          throw new TypeError("get range.length must be a positive safe integer");
        }
      }

      if (hooks.getDelayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, hooks.getDelayMs));
      }
      if (hooks.failNextGet) {
        hooks.failNextGet = false;
        throw new EdgeBucketError("backend_unavailable", "Simulated transient bucket get error");
      }

      const entry = store.get(cleanKey);
      if (!entry) return null;

      if (options?.ifMatch !== undefined && entry.etag !== options.ifMatch) {
        throw new EdgeBucketError("precondition_failed", "get ifMatch precondition failed");
      }
      if (options?.ifNoneMatch !== undefined && entry.etag === options.ifNoneMatch) {
        throw new EdgeBucketError("precondition_failed", "get ifNoneMatch precondition failed");
      }

      const totalSize = entry.bytes.byteLength;
      if (options?.range !== undefined) {
        const { offset, length } = options.range;
        if (offset >= totalSize) {
          throw new EdgeBucketError(
            "range_not_satisfiable",
            "Requested range is past end of object",
          );
        }
        const end = length !== undefined ? Math.min(totalSize, offset + length) : totalSize;
        const slice = entry.bytes.subarray(offset, end);
        return {
          body: bytesToReadableStream(slice),
          etag: entry.etag,
          size: totalSize,
          partial: true,
          range: { offset, length: slice.byteLength },
          ...(entry.contentType !== undefined ? { contentType: entry.contentType } : {}),
        };
      }

      return {
        body: bytesToReadableStream(entry.bytes),
        etag: entry.etag,
        size: totalSize,
        partial: false,
        ...(entry.contentType !== undefined ? { contentType: entry.contentType } : {}),
      };
    },

    async put(key, body, options) {
      const cleanKey = checkBucketKey(key);
      checkClosedOpts(options, ALLOWED_EDGE_PUT_OPTS, "put");

      const optsObj = options as Record<string, unknown> | undefined;
      const hasIfMatch = optsObj !== undefined && Object.hasOwn(optsObj, "ifMatch");
      const hasIfNoneMatch = optsObj !== undefined && Object.hasOwn(optsObj, "ifNoneMatch");
      if (hasIfMatch && hasIfNoneMatch) {
        throw new TypeError(
          "Edge ObjectBucket/1.0.0 put() ifMatch and ifNoneMatch are mutually exclusive",
        );
      }
      if (hasIfMatch && (typeof options?.ifMatch !== "string" || options.ifMatch.length === 0)) {
        throw new TypeError("Edge ObjectBucket/1.0.0 put() ifMatch must be a non-empty string");
      }
      if (hasIfNoneMatch && options?.ifNoneMatch !== "*") {
        throw new TypeError('Edge ObjectBucket/1.0.0 put() ifNoneMatch must be "*"');
      }
      if (
        optsObj !== undefined &&
        Object.hasOwn(optsObj, "contentType") &&
        (typeof options?.contentType !== "string" || options.contentType.length === 0)
      ) {
        throw new TypeError("Edge ObjectBucket/1.0.0 put() contentType must be a non-empty string");
      }

      const declaredLength = validateDeclaredContentLength(
        optsObj,
        EDGE_BUCKET_LIMITS.maxSinglePutBytes,
        "value_too_large",
      );

      if (hooks.failNextPut) {
        hooks.failNextPut = false;
        throw new EdgeBucketError("backend_unavailable", "Simulated transient bucket put error");
      }

      // Stage body and compute ETag BEFORE atomic conditional publication
      const bytes = await stageEdgeBody(
        body,
        declaredLength,
        EDGE_BUCKET_LIMITS.maxSinglePutBytes,
        "value_too_large",
      );
      const etag = await computeStrongEtag(bytes);

      // Atomic synchronous check-and-publish (no await between check and set!)
      const existing = store.get(cleanKey);
      if (options?.ifNoneMatch === "*" && existing !== undefined) {
        throw new EdgeBucketError("precondition_failed", "Object already exists (ifNoneMatch=*)");
      }
      if (options?.ifMatch !== undefined && (!existing || existing.etag !== options.ifMatch)) {
        throw new EdgeBucketError("precondition_failed", "put ifMatch precondition failed");
      }

      store.set(cleanKey, {
        bytes,
        etag,
        ...(options?.contentType !== undefined ? { contentType: options.contentType } : {}),
        uploadedAtMillis: Date.now(),
      });
      return { etag, size: bytes.byteLength };
    },

    async delete(key: string): Promise<void> {
      const cleanKey = checkBucketKey(key);
      if (hooks.failNextDelete) {
        hooks.failNextDelete = false;
        throw new EdgeBucketError("backend_unavailable", "Simulated transient bucket delete error");
      }
      store.delete(cleanKey);
    },

    async list(options) {
      checkClosedOpts(options, ALLOWED_EDGE_LIST_OPTS, "list");
      const prefix = options?.prefix ?? "";
      const delimiter = options?.delimiter;
      const limit = options?.limit ?? EDGE_BUCKET_LIMITS.defaultListLimit;

      if (
        !Number.isSafeInteger(limit) ||
        limit < 1 ||
        limit > EDGE_BUCKET_LIMITS.maxListPageObjects
      ) {
        throw new TypeError(`list limit must be 1..${EDGE_BUCKET_LIMITS.maxListPageObjects}`);
      }

      let afterKey: string | undefined;
      if (options?.cursor !== undefined) {
        if (!options.cursor.startsWith("edge-cursor:")) {
          throw new EdgeBucketError("invalid_cursor", "Unrecognized list cursor");
        }
        afterKey = options.cursor.slice("edge-cursor:".length);
      }

      const matchingKeys = Array.from(store.keys())
        .filter((k) => k.startsWith(prefix))
        .sort(compareUtf8Lex);

      const entries: ({ kind: "object"; key: string } | { kind: "prefix"; prefix: string })[] = [];
      const seenPrefixes = new Set<string>();

      for (const k of matchingKeys) {
        if (delimiter) {
          const rest = k.slice(prefix.length);
          const idx = rest.indexOf(delimiter);
          if (idx >= 0) {
            const rolled = prefix + rest.slice(0, idx + delimiter.length);
            if (!seenPrefixes.has(rolled)) {
              seenPrefixes.add(rolled);
              entries.push({ kind: "prefix", prefix: rolled });
            }
            continue;
          }
        }
        entries.push({ kind: "object", key: k });
      }

      const filtered = afterKey
        ? entries.filter(
            (e) => compareUtf8Lex(e.kind === "object" ? e.key : e.prefix, afterKey!) > 0,
          )
        : entries;

      const page = filtered.slice(0, limit);
      const truncated = filtered.length > limit;
      const objects: EdgeBucketListItem[] = [];
      const prefixes: string[] = [];

      for (const item of page) {
        if (item.kind === "prefix") {
          prefixes.push(item.prefix);
        } else {
          const obj = store.get(item.key)!;
          objects.push({
            key: item.key,
            etag: obj.etag,
            size: obj.bytes.byteLength,
            uploadedAtMillis: obj.uploadedAtMillis,
          });
        }
      }

      const lastItem = page[page.length - 1];
      const cursor =
        truncated && lastItem
          ? `edge-cursor:${lastItem.kind === "object" ? lastItem.key : lastItem.prefix}`
          : undefined;

      return {
        objects,
        prefixes,
        truncated,
        ...(cursor !== undefined ? { cursor } : {}),
      };
    },

    async createMultipartUpload(key, options) {
      const cleanKey = checkBucketKey(key);
      checkClosedOpts(options, ALLOWED_EDGE_CREATE_MP_OPTS, "createMultipartUpload");
      const uploadId = `mp_${++uploadSeq}`;
      uploads.set(uploadId, {
        key: cleanKey,
        ...(options?.contentType !== undefined ? { contentType: options.contentType } : {}),
        parts: new Map(),
      });
      return { uploadId };
    },

    async uploadPart(key, uploadId, partNumber, body, options) {
      const cleanKey = checkBucketKey(key);
      checkClosedOpts(options, ALLOWED_EDGE_UPLOAD_PART_OPTS, "uploadPart");
      if (!Number.isSafeInteger(partNumber) || partNumber < 1 || partNumber > 10_000) {
        throw new TypeError("uploadPart partNumber must be an integer in 1..10000");
      }
      const declaredLength = validateDeclaredContentLength(
        options as Record<string, unknown> | undefined,
        EDGE_BUCKET_LIMITS.maxObjectBytes,
        "invalid_body",
      );
      const upload = uploads.get(uploadId);
      if (!upload || upload.key !== cleanKey) {
        throw new EdgeBucketError("upload_not_found", `Unknown multipart upload "${uploadId}"`);
      }
      const bytes = await stageEdgeBody(
        body,
        declaredLength,
        EDGE_BUCKET_LIMITS.maxObjectBytes,
        "invalid_body",
      );
      const etag = await computeStrongEtag(bytes);
      // Re-verify upload still open after async staging
      if (!uploads.has(uploadId)) {
        throw new EdgeBucketError("upload_not_found", `Multipart upload "${uploadId}" was closed`);
      }
      upload.parts.set(partNumber, { bytes, etag });
      return { etag, partNumber };
    },

    async completeMultipartUpload(key, uploadId, parts) {
      const cleanKey = checkBucketKey(key);
      if (!Array.isArray(parts) || parts.length < 1 || parts.length > 10_000) {
        throw new TypeError("completeMultipartUpload requires 1..10000 parts");
      }

      // Structural, closed-member, ordering & duplicate validation -> TypeError per §6 Error Boundary
      let prevNum = 0;
      for (let i = 0; i < parts.length; i++) {
        if (!Object.hasOwn(parts, i)) {
          throw new TypeError(`Sparse parts array at index ${i}`);
        }
        const part = parts[i];
        if (!isPlainObj(part)) {
          throw new TypeError("Each multipart completion part must be a plain object");
        }
        for (const k of Object.keys(part)) {
          if (!ALLOWED_COMPLETION_PART_KEYS.has(k)) {
            throw new TypeError(`Unknown completion part property "${k}"`);
          }
        }
        if (
          typeof part.partNumber !== "number" ||
          !Number.isSafeInteger(part.partNumber) ||
          part.partNumber < 1 ||
          part.partNumber > 10_000
        ) {
          throw new TypeError("Completion partNumber must be an integer in 1..10000");
        }
        if (part.partNumber <= prevNum) {
          throw new TypeError(
            "completeMultipartUpload parts must be strictly ascending without duplicates",
          );
        }
        prevNum = part.partNumber;
        if (
          typeof part.etag !== "string" ||
          part.etag.length < 1 ||
          part.etag.length > EDGE_BUCKET_LIMITS.maxEtagChars
        ) {
          throw new TypeError("Completion part etag must be a non-empty string (<= 256 chars)");
        }
      }

      const upload = uploads.get(uploadId);
      if (!upload || upload.key !== cleanKey) {
        throw new EdgeBucketError("upload_not_found", `Unknown multipart upload "${uploadId}"`);
      }

      let nonFinalSize: number | undefined;
      const chunks: Uint8Array[] = [];
      let totalSize = 0;

      for (let i = 0; i < parts.length; i++) {
        const part = parts[i]!;
        const stored = upload.parts.get(part.partNumber);
        if (!stored || stored.etag !== part.etag) {
          throw new EdgeBucketError("invalid_part", `Invalid or stale part ${part.partNumber}`);
        }
        const isFinal = i === parts.length - 1;
        if (!isFinal) {
          if (stored.bytes.byteLength < MIN_NON_FINAL_PART_BYTES) {
            throw new EdgeBucketError(
              "invalid_part",
              `Non-final part ${part.partNumber} is smaller than ${MIN_NON_FINAL_PART_BYTES} bytes`,
            );
          }
          if (nonFinalSize === undefined) {
            nonFinalSize = stored.bytes.byteLength;
          } else if (stored.bytes.byteLength !== nonFinalSize) {
            throw new EdgeBucketError("invalid_part", "All non-final parts must have equal size");
          }
        }
        totalSize += stored.bytes.byteLength;
        if (totalSize > EDGE_BUCKET_LIMITS.maxObjectBytes) {
          throw new EdgeBucketError(
            "value_too_large",
            `Assembled multipart object exceeds ${EDGE_BUCKET_LIMITS.maxObjectBytes} bytes`,
          );
        }
        chunks.push(stored.bytes);
      }

      const combined = new Uint8Array(totalSize);
      let offset = 0;
      for (const c of chunks) {
        combined.set(c, offset);
        offset += c.byteLength;
      }
      const etag = await computeStrongEtag(combined);
      store.set(cleanKey, {
        bytes: combined,
        etag,
        ...(upload.contentType !== undefined ? { contentType: upload.contentType } : {}),
        uploadedAtMillis: Date.now(),
      });
      uploads.delete(uploadId);
      return { etag, size: totalSize };
    },

    async abortMultipartUpload(key, uploadId) {
      const cleanKey = checkBucketKey(key);
      const upload = uploads.get(uploadId);
      if (!upload || upload.key !== cleanKey) {
        throw new EdgeBucketError("upload_not_found", `Unknown multipart upload "${uploadId}"`);
      }
      uploads.delete(uploadId);
    },
  };

  return { bucket, store, hooks };
}

// ---------------------------------------------------------------------------
// Cloudflare R2 Conformance Mock
// ---------------------------------------------------------------------------

export interface MockR2Bucket {
  readonly bucket: R2BucketLike;
  readonly store: Map<string, StoredBucketObject>;
}

/**
 * Creates an in-memory Cloudflare R2 test mock reproducing native R2 behaviors:
 * - Distinct unquoted `etag` vs quoted `httpEtag` (rejecting quoted ETags in `onlyIf`)
 * - Failed conditional `put` returns `null`; failed conditional `get` omits `body`
 * - Unsatisfiable `range` throws R2 error `(10039)`
 * - Rejects generic unknown-length Web `ReadableStream` in `put`
 * - Atomic conditional writes & combined lexicographic list pagination
 */
export function createMockR2Bucket(): MockR2Bucket {
  const store = new Map<string, StoredBucketObject>();

  const validateR2ConditionalEtag = (val: string | undefined): void => {
    if (val && val !== "*" && (val.startsWith('"') || val.endsWith('"'))) {
      throw new TypeError(
        "R2 onlyIf object-form etagMatches/etagDoesNotMatch expects raw unquoted etag",
      );
    }
  };

  const bucket: R2BucketLike = {
    async head(key: string): Promise<R2ObjectLike | null> {
      const entry = store.get(key);
      if (!entry) return null;
      return {
        key,
        etag: entry.etag,
        httpEtag: `"${entry.etag}"`,
        size: entry.bytes.byteLength,
        uploaded: new Date(entry.uploadedAtMillis),
        ...(entry.contentType ? { httpMetadata: { contentType: entry.contentType } } : {}),
      };
    },

    async get(key, options): Promise<R2ObjectLike | null> {
      validateR2ConditionalEtag(options?.onlyIf?.etagMatches);
      validateR2ConditionalEtag(options?.onlyIf?.etagDoesNotMatch);

      const entry = store.get(key);
      if (!entry) return null;

      const metaOnly: R2ObjectLike = {
        key,
        etag: entry.etag,
        httpEtag: `"${entry.etag}"`,
        size: entry.bytes.byteLength,
        uploaded: new Date(entry.uploadedAtMillis),
        ...(entry.contentType ? { httpMetadata: { contentType: entry.contentType } } : {}),
      };

      if (options?.onlyIf?.etagMatches && entry.etag !== options.onlyIf.etagMatches) {
        return metaOnly;
      }
      if (options?.onlyIf?.etagDoesNotMatch && entry.etag === options.onlyIf.etagDoesNotMatch) {
        return metaOnly;
      }

      let bytes = entry.bytes;
      if (options?.range) {
        const { offset, length } = options.range;
        if (offset >= bytes.byteLength) {
          throw new Error("R2Error: The requested range is not satisfiable (10039)");
        }
        const end =
          length !== undefined ? Math.min(bytes.byteLength, offset + length) : bytes.byteLength;
        bytes = bytes.subarray(offset, end);
      }

      return {
        ...metaOnly,
        body: bytesToReadableStream(bytes),
        async arrayBuffer() {
          return bytes.buffer.slice(
            bytes.byteOffset,
            bytes.byteOffset + bytes.byteLength,
          ) as ArrayBuffer;
        },
      };
    },

    async put(key, value, options): Promise<R2ObjectLike | null> {
      validateR2ConditionalEtag(options?.onlyIf?.etagMatches);
      validateR2ConditionalEtag(options?.onlyIf?.etagDoesNotMatch);

      let bytes: Uint8Array;
      if (typeof value === "string") {
        bytes = textEncoder.encode(value);
      } else if (value instanceof ArrayBuffer) {
        bytes = new Uint8Array(value.slice(0));
      } else if (ArrayBuffer.isView(value)) {
        bytes = new Uint8Array(
          value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength),
        );
      } else if (value instanceof Blob) {
        bytes = new Uint8Array(await value.arrayBuffer());
      } else if (value instanceof ReadableStream) {
        throw new TypeError(
          "R2 put() requires a known-length stream (FixedLengthStream) or ArrayBuffer",
        );
      } else {
        throw new TypeError("Unsupported R2 put() body");
      }

      // Compute raw hex etag BEFORE atomic synchronous condition check & store write
      const etag = await computeSha256Hex(bytes);
      const existing = store.get(key);
      if (options?.onlyIf?.etagDoesNotMatch === "*" && existing) {
        return null;
      }
      if (
        options?.onlyIf?.etagMatches &&
        (!existing || existing.etag !== options.onlyIf.etagMatches)
      ) {
        return null;
      }

      const uploadedAtMillis = Date.now();
      const contentType = options?.httpMetadata?.contentType;
      store.set(key, {
        bytes,
        etag,
        ...(contentType !== undefined ? { contentType } : {}),
        uploadedAtMillis,
      });
      return {
        key,
        etag,
        httpEtag: `"${etag}"`,
        size: bytes.byteLength,
        uploaded: new Date(uploadedAtMillis),
        ...(contentType !== undefined ? { httpMetadata: { contentType } } : {}),
      };
    },

    async delete(keys: string | string[]): Promise<void> {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) store.delete(k);
    },

    async list(options) {
      const prefix = options?.prefix ?? "";
      const delimiter = options?.delimiter;
      const limit = options?.limit ?? 1000;
      const keys = Array.from(store.keys())
        .filter((k) => k.startsWith(prefix))
        .sort(compareUtf8Lex);

      const entries: ({ kind: "object"; key: string } | { kind: "prefix"; prefix: string })[] = [];
      const seen = new Set<string>();

      for (const k of keys) {
        if (delimiter) {
          const rest = k.slice(prefix.length);
          const idx = rest.indexOf(delimiter);
          if (idx >= 0) {
            const p = prefix + rest.slice(0, idx + delimiter.length);
            if (!seen.has(p)) {
              seen.add(p);
              entries.push({ kind: "prefix", prefix: p });
            }
            continue;
          }
        }
        entries.push({ kind: "object", key: k });
      }

      const afterKey = options?.cursor?.startsWith("r2-cursor:")
        ? options.cursor.slice("r2-cursor:".length)
        : undefined;
      const filtered = afterKey
        ? entries.filter(
            (e) => compareUtf8Lex(e.kind === "object" ? e.key : e.prefix, afterKey) > 0,
          )
        : entries;

      const page = filtered.slice(0, limit);
      const truncated = filtered.length > limit;
      const objects: R2ObjectLike[] = [];
      const delimitedPrefixes: string[] = [];

      for (const item of page) {
        if (item.kind === "prefix") {
          delimitedPrefixes.push(item.prefix);
        } else {
          const entry = store.get(item.key)!;
          objects.push({
            key: item.key,
            etag: entry.etag,
            httpEtag: `"${entry.etag}"`,
            size: entry.bytes.byteLength,
            uploaded: new Date(entry.uploadedAtMillis),
          });
        }
      }

      const last = page[page.length - 1];
      const cursor =
        truncated && last
          ? `r2-cursor:${last.kind === "object" ? last.key : last.prefix}`
          : undefined;

      return {
        objects,
        truncated,
        ...(cursor !== undefined ? { cursor } : {}),
        delimitedPrefixes,
      };
    },
  };

  return { bucket, store };
}

// ---------------------------------------------------------------------------
// Mock Takosumi Interface OAuth `/oauth/userinfo` Fetch Interceptor
// ---------------------------------------------------------------------------

export interface MockInterfaceOAuthTokenRecord {
  readonly token_use?: string;
  readonly sub: string;
  readonly aud: string;
  readonly scope: string;
  readonly exp?: number;
  readonly takosumi?: Partial<TakosumiInterfaceEvidence>;
}

export interface MockInterfaceOAuthFetchOptions {
  readonly issuerUrl: string;
  readonly tokens: Record<string, MockInterfaceOAuthTokenRecord>;
  /** Optional simulated network latency in milliseconds (respects AbortSignal). */
  readonly delayMs?: number;
  /** Optional HTTP status override for `/oauth/userinfo` (e.g. 500 or 302). */
  readonly statusOverride?: number;
  /** Optional fallback fetch for non-userinfo URLs. */
  readonly fallbackFetch?: typeof fetch;
}

export interface MockInterfaceOAuthCall {
  readonly url: string;
  readonly method: string;
  readonly authorization: string | null;
}

export interface MockInterfaceOAuthFetch {
  readonly fetch: typeof fetch;
  readonly calls: MockInterfaceOAuthCall[];
  readonly tokens: Map<string, MockInterfaceOAuthTokenRecord>;
}

function sleepWithAbort(ms: number, signal?: AbortSignal | null): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const err = new Error("The operation was aborted");
      err.name = "AbortError";
      reject(err);
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      const err = new Error("The operation was aborted");
      err.name = "AbortError";
      reject(err);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Creates a mock `fetch` interceptor for Takosumi Interface OAuth `${issuerUrl}/oauth/userinfo`
 * verification tests, recording every call and honoring `AbortSignal` timeouts.
 */
export function createMockInterfaceOAuthFetch(
  options: MockInterfaceOAuthFetchOptions,
): MockInterfaceOAuthFetch {
  const expectedUrl = `${options.issuerUrl.trim().replace(/\/+$/u, "")}/oauth/userinfo`;
  const calls: MockInterfaceOAuthCall[] = [];
  const tokenMap = new Map<string, MockInterfaceOAuthTokenRecord>(Object.entries(options.tokens));

  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const method = (
      init?.method ?? (input instanceof Request ? input.method : "GET")
    ).toUpperCase();
    const headers = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    const authorization = headers.get("authorization");

    if (url !== expectedUrl) {
      if (options.fallbackFetch) {
        return options.fallbackFetch(input, init);
      }
      return new Response(JSON.stringify({ error: "Not Found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    }

    calls.push({ url, method, authorization });

    if (options.delayMs && options.delayMs > 0) {
      await sleepWithAbort(options.delayMs, init?.signal);
    }

    if (options.statusOverride !== undefined) {
      return new Response("Overridden response", { status: options.statusOverride });
    }

    if (method !== "GET" || !authorization || !authorization.startsWith("Bearer ")) {
      return new Response(JSON.stringify({ error: "invalid_token" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    }

    const token = authorization.slice("Bearer ".length).trim();
    const record = tokenMap.get(token);
    if (!record) {
      return new Response(JSON.stringify({ error: "invalid_token" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    }

    return new Response(
      JSON.stringify({
        token_use: record.token_use ?? "interface_oauth",
        sub: record.sub,
        aud: record.aud,
        scope: record.scope,
        ...(record.exp !== undefined ? { exp: record.exp } : {}),
        ...(record.takosumi !== undefined ? { takosumi: record.takosumi } : {}),
      }),
      {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      },
    );
  }) as typeof fetch;

  return { fetch: mockFetch, calls, tokens: tokenMap };
}
