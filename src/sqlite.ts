/**
 * Dual-runtime SQLite client for:
 * 1. Takoform Edge SQLiteDatabase/1.0.0 (`query`, `execute`, `transaction`)
 * 2. Cloudflare D1 (`prepare`, `bind`, `all`, `first`, `run`, `batch`)
 *
 * Conforms strictly to the frozen Takoform SQLiteDatabase/1.0.0 Error Boundary
 * and EdgeSqlValue model, while handling Cloudflare D1's JS byte-array BLOBs
 * and distinguishing post-commit D1 result conversion errors.
 * Pure Web Standard — zero node:* or bun:* imports.
 */

const textEncoder = new TextEncoder();

export const EDGE_SQL_LIMITS = {
  maxBoundParameters: 100,
  maxStatementsPerTransaction: 100,
  maxStatementBytes: 100_000,
  maxTextBytesPerValue: 1_000_000,
  maxBlobBytesPerValue: 1_000_000,
  maxBase64CharsPerValue: 1_333_336,
  maxColumnsPerRow: 100,
  maxColumnNameBytes: 128,
  maxRowsPerStatement: 10_000,
  maxRowBytes: 2_000_000,
  maxResultBytesPerCall: 8_388_608,
} as const;

export type EdgeSqlErrorCode =
  | "sql_error"
  | "numeric_out_of_range"
  | "busy"
  | "backend_unavailable";

export class EdgeSqlError extends Error {
  readonly code: EdgeSqlErrorCode;
  readonly committed: boolean;

  constructor(code: EdgeSqlErrorCode, message: string, committed = false) {
    super(message);
    this.name = code;
    this.code = code;
    this.committed = committed;
  }
}

/**
 * Thrown when client-side result normalization/validation fails AFTER a Cloudflare D1
 * write or batch has already executed and potentially committed on the backend.
 * (Unlike Takoform Edge SQLiteDatabase/1.0.0, which validates and rolls back pre-commit.)
 */
export class EdgeSqlPostCommitError extends EdgeSqlError {
  override readonly committed = true;

  constructor(code: EdgeSqlErrorCode, message: string) {
    super(code, message, true);
  }
}

export interface EdgeSqlBlobValue {
  readonly encoding: "base64";
  readonly data: string;
}

export type EdgeSqlValue = null | number | string | EdgeSqlBlobValue;
export type SqlRow = Record<string, EdgeSqlValue>;

export interface SqlStatement {
  readonly sql: string;
  readonly params?: readonly EdgeSqlValue[];
}

export interface EdgeSqlExecuteResult<T = Record<string, unknown>> {
  readonly rows: T[];
  readonly rowsWritten: number;
}

export interface EdgeSqliteV1Binding {
  query(
    sql: string,
    params?: EdgeSqlValue[],
  ): Promise<{ rows: Record<string, unknown>[]; rowsWritten: 0 }>;
  execute(
    sql: string,
    params?: EdgeSqlValue[],
  ): Promise<{ rows: Record<string, unknown>[]; rowsWritten: number }>;
  transaction(
    statements: { sql: string; params?: EdgeSqlValue[] }[],
  ): Promise<{ results: { rows: Record<string, unknown>[]; rowsWritten: number }[] }>;
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(column?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{
    results: T[];
    success?: boolean;
    meta?: { changes?: number };
  }>;
  run(): Promise<{ results?: unknown[]; success?: boolean; meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
  batch?<T = Record<string, unknown>>(
    statements: D1PreparedStatementLike[],
  ): Promise<{ results: T[]; success?: boolean; meta?: { changes?: number } }[]>;
}

export type AnySqliteBinding = EdgeSqliteV1Binding | D1DatabaseLike;

export interface EdgeSqliteClient {
  readonly runtime: "edge-v1" | "d1";
  /**
   * Executes a read-only statement. On Takoform Edge SQLiteDatabase/1.0.0,
   * `query()` runs inside an always-rolled-back transaction — NEVER use `query()`
   * for writes (even with `RETURNING`); use `execute()` or `transaction()` instead.
   */
  query<T = Record<string, unknown>>(sql: string, params?: readonly EdgeSqlValue[]): Promise<T[]>;
  /** Executes a read-only statement and returns the first row or `null`. */
  queryFirst<T = Record<string, unknown>>(
    sql: string,
    params?: readonly EdgeSqlValue[],
  ): Promise<T | null>;
  /**
   * Executes a statement (including `INSERT`/`UPDATE`/`DELETE ... RETURNING` and
   * `WITH ...` DML) and returns materialized rows alongside `rowsWritten`.
   */
  execute<T = Record<string, unknown>>(
    sql: string,
    params?: readonly EdgeSqlValue[],
  ): Promise<EdgeSqlExecuteResult<T>>;
  /**
   * Atomically executes 1..100 ordered statements (returns `[]` for an empty list).
   * Note: On Takoform Edge, output validation occurs pre-commit with full rollback.
   * On Cloudflare D1, post-execution conversion errors throw `EdgeSqlPostCommitError`.
   */
  transaction(statements: readonly SqlStatement[]): Promise<EdgeSqlExecuteResult[]>;
}

const BASE64_STANDARD_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u;

const ALLOWED_STATEMENT_KEYS = new Set(["sql", "params"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

// Feature-detect ES2024 String.prototype.isWellFormed() for native lone-surrogate
// checking without touching legacy RegExp static state; fall back to a code-unit
// surrogate scan (intentionally omitting /u) on ES2022/ES2023 runtimes.
const nativeIsWellFormed = (String.prototype as { isWellFormed?: () => boolean }).isWellFormed;
const SURROGATE_CODE_UNIT_RE = /[\uD800-\uDFFF]/;
const RESET_REGEXP_STATICS_RE = /(?:)/;

/**
 * Checks whether a UTF-16 string contains any unpaired (lone) surrogate code unit.
 */
export function hasLoneSurrogate(str: string): boolean {
  if (typeof nativeIsWellFormed === "function") {
    return !nativeIsWellFormed.call(str);
  }
  const match = SURROGATE_CODE_UNIT_RE.exec(str);
  if (match === null) return false;
  const firstIndex = match.index;
  RESET_REGEXP_STATICS_RE.test("");
  for (let i = firstIndex; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
      } else {
        return true;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Encodes binary bytes as a canonical Takoform Edge SQLite BLOB value
 * (`{ encoding: "base64", data }` using RFC 4648 section 4 padded base64).
 */
export function encodeSqlBlob(bytes: Uint8Array): EdgeSqlBlobValue {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("encodeSqlBlob expects a Uint8Array");
  }
  if (bytes.byteLength > EDGE_SQL_LIMITS.maxBlobBytesPerValue) {
    throw new TypeError(`BLOB exceeds ${EDGE_SQL_LIMITS.maxBlobBytesPerValue} bytes`);
  }
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return { encoding: "base64", data: btoa(binary) };
}

/**
 * Decodes a canonical EdgeSqlBlobValue into raw bytes after strict RFC 4648 validation.
 * Rejects malformed or oversized inputs with `TypeError` per SQLiteDatabase/1.0.0 §6.
 */
export function decodeSqlBlob(blob: EdgeSqlBlobValue): Uint8Array {
  if (!isPlainObject(blob)) {
    throw new TypeError("EdgeSqlBlobValue must be a plain object");
  }
  const keys = Object.keys(blob);
  if (keys.length !== 2 || blob.encoding !== "base64" || typeof blob.data !== "string") {
    throw new TypeError('EdgeSqlBlobValue must be { encoding: "base64", data: string }');
  }
  if (
    hasLoneSurrogate(blob.data) ||
    blob.data.length > EDGE_SQL_LIMITS.maxBase64CharsPerValue ||
    !BASE64_STANDARD_RE.test(blob.data)
  ) {
    throw new TypeError("Malformed RFC 4648 base64 BLOB data");
  }
  const binary = atob(blob.data);
  if (binary.length > EDGE_SQL_LIMITS.maxBlobBytesPerValue) {
    throw new TypeError(`BLOB exceeds ${EDGE_SQL_LIMITS.maxBlobBytesPerValue} decoded bytes`);
  }
  if (btoa(binary) !== blob.data) {
    throw new TypeError("Non-canonical RFC 4648 base64 BLOB padding");
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Strictly validates and normalizes a single EdgeSqlValue input per SQLiteDatabase/1.0.0 §6:
 * - `null` -> `null`
 * - finite `number` with `|n| <= Number.MAX_SAFE_INTEGER` (`-0` -> `+0`)
 * - well-formed UTF-8 `string` within `maxTextBytesPerValue`
 * - closed `{ encoding: "base64", data }` BLOB within `maxBlobBytesPerValue`
 * All invalid JS input shapes/types/ranges throw `TypeError`.
 */
export function normalizeEdgeSqlValue(value: unknown): EdgeSqlValue {
  if (value === null) return null;

  if (typeof value === "number") {
    if (!Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER) {
      throw new TypeError(`SQL numeric parameter out of safe range: ${String(value)}`);
    }
    return Object.is(value, -0) ? 0 : value;
  }

  if (typeof value === "string") {
    if (hasLoneSurrogate(value)) {
      throw new TypeError("SQL text parameter contains unpaired UTF-16 surrogate");
    }
    if (textEncoder.encode(value).byteLength > EDGE_SQL_LIMITS.maxTextBytesPerValue) {
      throw new TypeError(
        `SQL text parameter exceeds ${EDGE_SQL_LIMITS.maxTextBytesPerValue} UTF-8 bytes`,
      );
    }
    return value;
  }

  if (isPlainObject(value)) {
    const keys = Object.keys(value);
    if (keys.length === 2 && value.encoding === "base64" && typeof value.data === "string") {
      decodeSqlBlob(value as unknown as EdgeSqlBlobValue);
      return { encoding: "base64", data: value.data };
    }
  }

  throw new TypeError(
    `Unsupported EdgeSqlValue (${value === undefined ? "undefined" : typeof value}); expected null, finite safe number, string, or { encoding: "base64", data }`,
  );
}

/**
 * Validates and normalizes positional SQL parameter arrays (omitted or dense array of 0..100 items).
 * Rejects non-arrays, sparse arrays, and >100 items with `TypeError`.
 */
export function normalizeEdgeSqlParams(params?: readonly EdgeSqlValue[]): EdgeSqlValue[] {
  if (params === undefined) return [];
  if (!Array.isArray(params)) {
    throw new TypeError("SQL params must be an array");
  }
  if (params.length > EDGE_SQL_LIMITS.maxBoundParameters) {
    throw new TypeError(
      `Too many SQL parameters (${params.length} > ${EDGE_SQL_LIMITS.maxBoundParameters})`,
    );
  }
  const out: EdgeSqlValue[] = new Array(params.length);
  for (let i = 0; i < params.length; i++) {
    if (!Object.hasOwn(params, i)) {
      throw new TypeError(`Sparse SQL params array at index ${i}`);
    }
    out[i] = normalizeEdgeSqlValue(params[i]);
  }
  return out;
}

/**
 * Validates SQL input string per SQLiteDatabase/1.0.0 §6 Error Boundary:
 * - non-string, unpaired surrogate, or >100,000 UTF-8 bytes -> `TypeError`
 * - empty or whitespace-only -> `EdgeSqlError("sql_error")`
 */
export function validateSqlText(sql: unknown): string {
  if (typeof sql !== "string") {
    throw new TypeError("SQL statement must be a string");
  }
  if (hasLoneSurrogate(sql)) {
    throw new TypeError("SQL statement contains unpaired UTF-16 surrogate");
  }
  if (textEncoder.encode(sql).byteLength > EDGE_SQL_LIMITS.maxStatementBytes) {
    throw new TypeError(`SQL statement exceeds ${EDGE_SQL_LIMITS.maxStatementBytes} UTF-8 bytes`);
  }
  if (sql.trim().length === 0) {
    throw new EdgeSqlError("sql_error", "SQL statement must not be empty");
  }
  return sql;
}

function validateTransactionStatement(stmt: unknown): { sql: string; params: EdgeSqlValue[] } {
  if (!isPlainObject(stmt)) {
    throw new TypeError("Transaction statement must be a plain object");
  }
  for (const key of Object.keys(stmt)) {
    if (!ALLOWED_STATEMENT_KEYS.has(key)) {
      throw new TypeError(`Unknown transaction statement property "${key}"`);
    }
  }
  if (!Object.hasOwn(stmt, "sql")) {
    throw new TypeError("Transaction statement is missing required sql property");
  }
  const sql = validateSqlText(stmt.sql);
  const params = Object.hasOwn(stmt, "params")
    ? normalizeEdgeSqlParams(stmt.params as readonly EdgeSqlValue[] | undefined)
    : [];
  return { sql, params };
}

function isSqlIdentStart(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code >= 0x80;
}

function isSqlIdentContinue(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return isSqlIdentStart(ch) || (code >= 48 && code <= 57) || code === 36;
}

/**
 * Lexer-aware detection of an unquoted `RETURNING` keyword outside SQL literals,
 * comments, and Unicode/quoted identifiers.
 */
export function hasReturningClause(sql: string): boolean {
  let i = 0;
  const len = sql.length;

  while (i < len) {
    const ch = sql[i]!;
    const next = sql[i + 1];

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

    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i++;
      while (i < len) {
        if (sql[i] === quote) {
          if (sql[i + 1] === quote) {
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

    if (ch === "[") {
      i++;
      while (i < len && sql[i] !== "]") i++;
      i++;
      continue;
    }

    if (isSqlIdentStart(ch)) {
      const start = i;
      i++;
      while (i < len && isSqlIdentContinue(sql[i]!)) i++;
      if (sql.slice(start, i).toUpperCase() === "RETURNING") {
        return true;
      }
      continue;
    }

    i++;
  }

  return false;
}

/**
 * Type guard detecting a Takoform Edge `SQLiteDatabase/1.0.0` binding.
 */
export function isEdgeSqliteBinding(binding: unknown): binding is EdgeSqliteV1Binding {
  if (binding === null || typeof binding !== "object") return false;
  const b = binding as Partial<EdgeSqliteV1Binding>;
  return (
    typeof b.query === "function" &&
    typeof b.execute === "function" &&
    typeof b.transaction === "function"
  );
}

function toD1Param(value: EdgeSqlValue): null | number | string | Uint8Array {
  if (value !== null && typeof value === "object") {
    return decodeSqlBlob(value);
  }
  return value;
}

function makeOutputError(
  code: EdgeSqlErrorCode,
  message: string,
  postCommit: boolean,
): EdgeSqlError {
  return postCommit
    ? new EdgeSqlPostCommitError(code, `${message} (D1 operation may already have committed)`)
    : new EdgeSqlError(code, message);
}

function encodeOutputBlob(bytes: Uint8Array, postCommit: boolean): EdgeSqlBlobValue {
  if (bytes.byteLength > EDGE_SQL_LIMITS.maxBlobBytesPerValue) {
    throw makeOutputError(
      "sql_error",
      `Returned BLOB exceeds ${EDGE_SQL_LIMITS.maxBlobBytesPerValue} bytes`,
      postCommit,
    );
  }
  return encodeSqlBlob(bytes);
}

function normalizeSqlOutputValue(value: unknown, postCommit: boolean): EdgeSqlValue {
  if (value === null || value === undefined) return null;

  if (typeof value === "number") {
    if (!Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER) {
      throw makeOutputError(
        "numeric_out_of_range",
        `SQL returned number out of safe range: ${String(value)}`,
        postCommit,
      );
    }
    return Object.is(value, -0) ? 0 : value;
  }

  if (typeof value === "bigint") {
    const num = Number(value);
    if (!Number.isSafeInteger(num)) {
      throw makeOutputError(
        "numeric_out_of_range",
        `SQL returned integer out of safe range: ${value.toString()}`,
        postCommit,
      );
    }
    return num;
  }

  if (typeof value === "string") {
    if (hasLoneSurrogate(value)) {
      throw makeOutputError("sql_error", "SQL returned invalid UTF-16 string", postCommit);
    }
    if (textEncoder.encode(value).byteLength > EDGE_SQL_LIMITS.maxTextBytesPerValue) {
      throw makeOutputError(
        "sql_error",
        `Returned TEXT value exceeds ${EDGE_SQL_LIMITS.maxTextBytesPerValue} UTF-8 bytes`,
        postCommit,
      );
    }
    return value;
  }

  // Cloudflare D1 returns SQLite BLOBs as JS byte arrays (`number[]` of 0..255)
  if (Array.isArray(value)) {
    if (value.length > EDGE_SQL_LIMITS.maxBlobBytesPerValue) {
      throw makeOutputError(
        "sql_error",
        `Returned BLOB array exceeds ${EDGE_SQL_LIMITS.maxBlobBytesPerValue} bytes`,
        postCommit,
      );
    }
    const bytes = new Uint8Array(value.length);
    for (let i = 0; i < value.length; i++) {
      const b = value[i];
      if (typeof b !== "number" || !Number.isInteger(b) || b < 0 || b > 255) {
        throw makeOutputError(
          "sql_error",
          `Returned SQLite array contains non-byte value at index ${i}`,
          postCommit,
        );
      }
      bytes[i] = b;
    }
    return encodeOutputBlob(bytes, postCommit);
  }

  if (value instanceof Uint8Array) {
    return encodeOutputBlob(value, postCommit);
  }
  if (value instanceof ArrayBuffer) {
    return encodeOutputBlob(new Uint8Array(value), postCommit);
  }
  if (ArrayBuffer.isView(value)) {
    return encodeOutputBlob(
      new Uint8Array(value.buffer, value.byteOffset, value.byteLength),
      postCommit,
    );
  }

  if (isPlainObject(value) && value.encoding === "base64" && typeof value.data === "string") {
    try {
      decodeSqlBlob(value as unknown as EdgeSqlBlobValue);
    } catch (err) {
      throw makeOutputError(
        "sql_error",
        err instanceof Error ? err.message : "Invalid BLOB output",
        postCommit,
      );
    }
    return { encoding: "base64", data: value.data };
  }

  throw makeOutputError(
    "sql_error",
    `Unsupported SQL output column type: ${typeof value}`,
    postCommit,
  );
}

/**
 * Normalizes and enforces all SQLiteDatabase/1.0.0 output limits on a row object.
 */
export function normalizeSqlOutputRow(
  row: unknown,
  postCommit = false,
): Record<string, EdgeSqlValue> {
  if (row === null || typeof row !== "object") {
    throw makeOutputError("sql_error", "Unexpected non-object SQLite row", postCommit);
  }
  const entries = Object.entries(row as Record<string, unknown>);
  if (entries.length > EDGE_SQL_LIMITS.maxColumnsPerRow) {
    throw makeOutputError(
      "sql_error",
      `Row exceeds ${EDGE_SQL_LIMITS.maxColumnsPerRow} columns`,
      postCommit,
    );
  }

  const out: Record<string, EdgeSqlValue> = {};
  for (const [col, val] of entries) {
    if (
      hasLoneSurrogate(col) ||
      textEncoder.encode(col).byteLength > EDGE_SQL_LIMITS.maxColumnNameBytes
    ) {
      throw makeOutputError(
        "sql_error",
        `Column name "${col}" violates UTF-8 / ${EDGE_SQL_LIMITS.maxColumnNameBytes}-byte limit`,
        postCommit,
      );
    }
    out[col] = normalizeSqlOutputValue(val, postCommit);
  }

  const rowBytes = textEncoder.encode(JSON.stringify(out)).byteLength;
  if (rowBytes > EDGE_SQL_LIMITS.maxRowBytes) {
    throw makeOutputError(
      "sql_error",
      `SQLite row exceeds ${EDGE_SQL_LIMITS.maxRowBytes} bytes (${rowBytes})`,
      postCommit,
    );
  }
  return out;
}

/**
 * Validates and normalizes a complete statement result envelope (`{ rows, rowsWritten }`).
 */
export function validateSqlResultEnvelope(
  rawRows: readonly unknown[],
  rowsWritten: number,
  postCommit = false,
): { rows: Record<string, EdgeSqlValue>[]; rowsWritten: number } {
  if (rawRows.length > EDGE_SQL_LIMITS.maxRowsPerStatement) {
    throw makeOutputError(
      "sql_error",
      `Statement returned more than ${EDGE_SQL_LIMITS.maxRowsPerStatement} rows`,
      postCommit,
    );
  }
  const rows = rawRows.map((row) => normalizeSqlOutputRow(row, postCommit));
  const envelope = { rows, rowsWritten };
  const envelopeBytes = textEncoder.encode(JSON.stringify(envelope)).byteLength;
  if (envelopeBytes > EDGE_SQL_LIMITS.maxResultBytesPerCall) {
    throw makeOutputError(
      "sql_error",
      `SQLite result envelope exceeds ${EDGE_SQL_LIMITS.maxResultBytesPerCall} bytes`,
      postCommit,
    );
  }
  return envelope;
}

/**
 * Creates a unified `EdgeSqliteClient` by auto-detecting Takoform Edge
 * `SQLiteDatabase/1.0.0` vs Cloudflare D1 bindings.
 */
export function createEdgeSqliteClient(binding: AnySqliteBinding): EdgeSqliteClient {
  if (isEdgeSqliteBinding(binding)) {
    return {
      runtime: "edge-v1",
      async query<T = Record<string, unknown>>(
        sql: string,
        params?: readonly EdgeSqlValue[],
      ): Promise<T[]> {
        const cleanSql = validateSqlText(sql);
        const cleanParams = normalizeEdgeSqlParams(params);
        const res = await binding.query(cleanSql, cleanParams);
        return res.rows as T[];
      },
      async queryFirst<T = Record<string, unknown>>(
        sql: string,
        params?: readonly EdgeSqlValue[],
      ): Promise<T | null> {
        const cleanSql = validateSqlText(sql);
        const cleanParams = normalizeEdgeSqlParams(params);
        const res = await binding.query(cleanSql, cleanParams);
        return (res.rows[0] as T | undefined) ?? null;
      },
      async execute<T = Record<string, unknown>>(
        sql: string,
        params?: readonly EdgeSqlValue[],
      ): Promise<EdgeSqlExecuteResult<T>> {
        const cleanSql = validateSqlText(sql);
        const cleanParams = normalizeEdgeSqlParams(params);
        const res = await binding.execute(cleanSql, cleanParams);
        return { rows: res.rows as T[], rowsWritten: res.rowsWritten };
      },
      async transaction(statements: readonly SqlStatement[]): Promise<EdgeSqlExecuteResult[]> {
        if (!Array.isArray(statements)) {
          throw new TypeError("transaction statements must be an array");
        }
        if (statements.length === 0) return [];
        if (statements.length > EDGE_SQL_LIMITS.maxStatementsPerTransaction) {
          throw new TypeError(
            `Edge SQLite transaction limit exceeded (${statements.length} > ${EDGE_SQL_LIMITS.maxStatementsPerTransaction})`,
          );
        }
        const cleanStatements: { sql: string; params: EdgeSqlValue[] }[] = new Array(
          statements.length,
        );
        for (let i = 0; i < statements.length; i++) {
          if (!Object.hasOwn(statements, i)) {
            throw new TypeError(`Sparse transaction statements array at index ${i}`);
          }
          cleanStatements[i] = validateTransactionStatement(statements[i]);
        }
        const res = await binding.transaction(cleanStatements);
        return res.results;
      },
    };
  }

  const d1 = binding as Partial<D1DatabaseLike> | null | undefined;
  if (!d1 || typeof d1 !== "object" || typeof d1.prepare !== "function") {
    throw new TypeError(
      "Invalid SQLite binding: expected Takoform Edge SQLiteDatabase/1.0.0 or Cloudflare D1",
    );
  }

  const bindStmt = (sql: string, params?: readonly EdgeSqlValue[]): D1PreparedStatementLike => {
    const cleanSql = validateSqlText(sql);
    const cleanParams = normalizeEdgeSqlParams(params).map(toD1Param);
    const stmt = d1.prepare!(cleanSql);
    return cleanParams.length > 0 ? stmt.bind(...cleanParams) : stmt;
  };

  return {
    runtime: "d1",
    async query<T = Record<string, unknown>>(
      sql: string,
      params?: readonly EdgeSqlValue[],
    ): Promise<T[]> {
      const res = await bindStmt(sql, params).all<T>();
      const validated = validateSqlResultEnvelope(res.results ?? [], 0, false);
      return validated.rows as T[];
    },
    async queryFirst<T = Record<string, unknown>>(
      sql: string,
      params?: readonly EdgeSqlValue[],
    ): Promise<T | null> {
      const row = await bindStmt(sql, params).first<T>();
      if (row === null) return null;
      return normalizeSqlOutputRow(row, false) as T;
    },
    async execute<T = Record<string, unknown>>(
      sql: string,
      params?: readonly EdgeSqlValue[],
    ): Promise<EdgeSqlExecuteResult<T>> {
      const cleanSql = validateSqlText(sql);
      // Cloudflare D1 `.all()` executes writes, CTEs, SELECTs, and RETURNING uniformly
      // while returning both `results` and `meta.changes`.
      const res = await bindStmt(cleanSql, params).all<T>();
      const rawRows = res.results ?? [];
      const rowsWritten = res.meta?.changes ?? (hasReturningClause(cleanSql) ? rawRows.length : 0);
      const validated = validateSqlResultEnvelope(rawRows, rowsWritten, true);
      return { rows: validated.rows as T[], rowsWritten: validated.rowsWritten };
    },
    async transaction(statements: readonly SqlStatement[]): Promise<EdgeSqlExecuteResult[]> {
      if (!Array.isArray(statements)) {
        throw new TypeError("transaction statements must be an array");
      }
      if (statements.length === 0) return [];
      if (statements.length > EDGE_SQL_LIMITS.maxStatementsPerTransaction) {
        throw new TypeError(
          `Edge SQLite transaction limit exceeded (${statements.length} > ${EDGE_SQL_LIMITS.maxStatementsPerTransaction})`,
        );
      }
      if (typeof d1.batch !== "function") {
        throw new TypeError("D1 binding does not support batch() for atomic transactions");
      }
      const cleanStatements: { sql: string; params: EdgeSqlValue[] }[] = new Array(
        statements.length,
      );
      for (let i = 0; i < statements.length; i++) {
        if (!Object.hasOwn(statements, i)) {
          throw new TypeError(`Sparse transaction statements array at index ${i}`);
        }
        cleanStatements[i] = validateTransactionStatement(statements[i]);
      }
      const prepared = cleanStatements.map((stmt) => bindStmt(stmt.sql, stmt.params));
      const results = await d1.batch(prepared);

      const normalized: EdgeSqlExecuteResult[] = results.map((res, idx) => {
        const rawRows = res.results ?? [];
        const rowsWritten =
          res.meta?.changes ?? (hasReturningClause(cleanStatements[idx]!.sql) ? rawRows.length : 0);
        return validateSqlResultEnvelope(rawRows, rowsWritten, true);
      });

      const combinedBytes = textEncoder.encode(JSON.stringify({ results: normalized })).byteLength;
      if (combinedBytes > EDGE_SQL_LIMITS.maxResultBytesPerCall) {
        throw new EdgeSqlPostCommitError(
          "sql_error",
          `SQLite transaction output exceeds ${EDGE_SQL_LIMITS.maxResultBytesPerCall} bytes (D1 batch may already have committed)`,
        );
      }
      return normalized;
    },
  };
}
