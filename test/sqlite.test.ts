import { afterEach, describe, expect, test } from "bun:test";
import {
  EDGE_SQL_LIMITS,
  EdgeSqlError,
  EdgeSqlPostCommitError,
  createEdgeSqliteClient,
  decodeSqlBlob,
  encodeSqlBlob,
  hasLoneSurrogate,
  hasReturningClause,
  isEdgeSqliteBinding,
  normalizeEdgeSqlParams,
  normalizeEdgeSqlValue,
  validateSqlText,
} from "../src/sqlite.js";
import { createMockD1Database, createMockEdgeSqlite } from "../src/testing.js";

const SCHEMA_SQL = `
  CREATE TABLE items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    score REAL,
    payload BLOB
  );
`;

const cleanups: (() => void)[] = [];

afterEach(() => {
  for (const fn of cleanups) fn();
  cleanups.length = 0;
});

describe("EdgeSqlValue normalization, BLOB encoding & SQL lexer", () => {
  test("normalizes valid values, converts -0 to +0, and round-trips base64 BLOBs", () => {
    expect(normalizeEdgeSqlValue(null)).toBeNull();
    expect(normalizeEdgeSqlValue("hello")).toBe("hello");
    expect(normalizeEdgeSqlValue(1.5)).toBe(1.5);
    expect(normalizeEdgeSqlValue(Number.MAX_SAFE_INTEGER)).toBe(9007199254740991);
    expect(normalizeEdgeSqlValue(-Number.MAX_SAFE_INTEGER)).toBe(-9007199254740991);

    const zero = normalizeEdgeSqlValue(-0);
    expect(Object.is(zero, 0)).toBe(true);
    expect(Object.is(zero, -0)).toBe(false);

    const raw = new Uint8Array([0, 1, 2, 131, 255]);
    const blob = encodeSqlBlob(raw);
    expect(blob).toEqual({ encoding: "base64", data: "AAECg/8=" });
    expect(normalizeEdgeSqlValue(blob)).toEqual(blob);
    expect(decodeSqlBlob(blob)).toEqual(raw);
  });

  test("rejects invalid inputs with TypeError per SQLiteDatabase/1.0.0 §6 Error Boundary", () => {
    for (const badInput of [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      9007199254740992,
      -9007199254740992,
      undefined,
      true,
      false,
      123n,
      new Uint8Array([1, 2]),
      new ArrayBuffer(2),
      "\uD800", // lone high surrogate
      "\uDC00", // lone low surrogate
      { type: "blob", data: "AA==" },
      { encoding: "base64", data: "AA==", extra: true },
      { encoding: "hex", data: "00" },
      { encoding: "base64", data: "AB==" }, // non-canonical base64 padding bits
      { encoding: "base64", data: "AA" }, // unpadded base64
      { encoding: "base64", data: "not!base64" },
    ]) {
      expect(() => normalizeEdgeSqlValue(badInput)).toThrow(TypeError);
    }

    // Blank SQL -> sql_error; lone surrogate or non-string SQL -> TypeError
    expect(() => validateSqlText("   ")).toThrow(EdgeSqlError);
    expect(() => validateSqlText("SELECT '\uD800'")).toThrow(TypeError);
    expect(() => validateSqlText(123)).toThrow(TypeError);
  });

  test("hasLoneSurrogate preserves exact surrogate semantics with ASCII/BMP fast-path", () => {
    // Valid strings: empty, ASCII, BMP non-ASCII, valid astral surrogate pairs
    for (const valid of [
      "",
      "plain ascii 1234567890+/",
      "日本語テスト café naïve résumé",
      "😀",
      "𠮷野家",
      "prefix 😀 middle 𠮷 suffix 🚀",
      "\uD800\uDC00",
      "\uDBFF\uDFFF",
      "A".repeat(1_000_000),
    ]) {
      expect(hasLoneSurrogate(valid)).toBe(false);
    }

    // Invalid strings containing any lone high or lone low surrogate
    for (const invalid of [
      "\uD800",
      "\uDBFF",
      "\uDC00",
      "\uDFFF",
      "\uDC00\uD800",
      "\uD800\uD83D\uDE00",
      "\uD83D\uDE00\uDC00",
      `${"A".repeat(100_000)}\uD800`,
      `${"日本語".repeat(10_000)}\uDC00`,
      `😀${"x".repeat(1000)}\uDBFF`,
    ]) {
      expect(hasLoneSurrogate(invalid)).toBe(true);
    }

    // Surrogate checks must not retain large strings in legacy global RegExp.input
    /(?:)/.test("");
    expect(hasLoneSurrogate(`${"A".repeat(100_000)}😀`)).toBe(false);
    expect(RegExp.input).toBe("");
  });

  test("enforces dense param arrays and max 100 bound parameters", () => {
    const ok100 = Array.from({ length: EDGE_SQL_LIMITS.maxBoundParameters }, (_, i) => i);
    expect(normalizeEdgeSqlParams(ok100)).toHaveLength(100);
    const bad101 = [...ok100, 100];
    expect(() => normalizeEdgeSqlParams(bad101)).toThrow(TypeError);

    // Non-array & sparse array rejected with TypeError
    expect(() => normalizeEdgeSqlParams(null as never)).toThrow(TypeError);
    const sparse = new Array<number>(2);
    sparse[0] = 1;
    expect(() => normalizeEdgeSqlParams(sparse)).toThrow(TypeError);
  });

  test("hasReturningClause ignores literals, comments, and Unicode identifiers", () => {
    expect(hasReturningClause("INSERT INTO items (name) VALUES (?1) RETURNING id")).toBe(true);
    expect(hasReturningClause("DELETE FROM items WHERE id = ?1 returning *")).toBe(true);
    expect(hasReturningClause("INSERT INTO items (name) VALUES ('returning soon')")).toBe(false);
    expect(hasReturningClause('INSERT INTO "returning" (name) VALUES (?1)')).toBe(false);
    expect(hasReturningClause("INSERT INTO items (name) VALUES (?1) -- RETURNING id")).toBe(false);
    expect(hasReturningClause("INSERT INTO items (name) VALUES (?1) /* RETURNING id */")).toBe(
      false,
    );
    expect(hasReturningClause("SELECT αRETURNING FROM items")).toBe(false);
  });

  test("rejects invalid bindings in createEdgeSqliteClient", () => {
    expect(isEdgeSqliteBinding(null)).toBe(false);
    expect(() => createEdgeSqliteClient({} as never)).toThrow(TypeError);
  });
});

for (const runtime of ["edge-v1", "d1"] as const) {
  describe(`EdgeSqliteClient unified operations (${runtime})`, () => {
    async function setup() {
      const mock =
        runtime === "edge-v1"
          ? await createMockEdgeSqlite({ schemaSql: SCHEMA_SQL })
          : await createMockD1Database({ schemaSql: SCHEMA_SQL });
      cleanups.push(mock.close);
      const client = createEdgeSqliteClient(mock.db);
      expect(client.runtime).toBe(runtime);
      return { client, mock };
    }

    test("executes INSERT/UPDATE/DELETE with RETURNING, CTE DML, SELECT, BLOB round-trip, and -0 normalization", async () => {
      const { client } = await setup();
      const blob = encodeSqlBlob(new Uint8Array([0, 1, 2, 131, 255]));

      const inserted = await client.execute<{
        id: number;
        name: string;
        score: number;
        payload: unknown;
      }>(
        "INSERT INTO items (name, score, payload) VALUES (?1, ?2, ?3) RETURNING id, name, score, payload",
        ["alpha", -0, blob],
      );
      expect(inserted.rowsWritten).toBe(1);
      expect(inserted.rows).toHaveLength(1);
      expect(inserted.rows[0]!.name).toBe("alpha");
      expect(Object.is(inserted.rows[0]!.score, 0)).toBe(true);
      expect(inserted.rows[0]!.payload).toEqual(blob);

      // CTE WITH ... INSERT reports exact rowsWritten === 1 on both Edge and D1
      const cteInsert = await client.execute(
        "WITH src(n, s) AS (VALUES (?1, ?2)) INSERT INTO items (name, score) SELECT n, s FROM src",
        ["cte-item", 2.5],
      );
      expect(cteInsert.rowsWritten).toBe(1);

      // execute("SELECT ...") returns rows and rowsWritten: 0 consistently on both runtimes
      const execSelect = await client.execute<{ n: number }>("SELECT 42 AS n");
      expect(execSelect).toEqual({ rows: [{ n: 42 }], rowsWritten: 0 });

      const first = await client.queryFirst<{
        id: number;
        payload: { encoding: "base64"; data: string };
      }>("SELECT id, payload FROM items WHERE name = ?1", ["alpha"]);
      expect(first?.id).toBe(inserted.rows[0]!.id);
      expect(decodeSqlBlob(first!.payload)).toEqual(new Uint8Array([0, 1, 2, 131, 255]));

      const updated = await client.execute(
        "UPDATE items SET name = 'returning literal', score = ?1 WHERE id = ?2",
        [1.5, first!.id],
      );
      expect(updated.rows).toEqual([]);
      expect(updated.rowsWritten).toBe(1);

      const all = await client.query<{ name: string; score: number }>(
        "SELECT name, score FROM items ORDER BY name",
      );
      expect(all).toEqual([
        { name: "cte-item", score: 2.5 },
        { name: "returning literal", score: 1.5 },
      ]);
    });

    test("runs atomic transactions, rolls back on error, and enforces 100-statement limit", async () => {
      const { client } = await setup();

      expect(await client.transaction([])).toEqual([]);

      const okRes = await client.transaction([
        { sql: "INSERT INTO items (name, score) VALUES (?1, ?2) RETURNING name", params: ["a", 1] },
        { sql: "INSERT INTO items (name, score) VALUES (?1, ?2)", params: ["b", 2] },
        { sql: "SELECT COUNT(*) AS cnt FROM items" },
      ]);
      expect(okRes).toHaveLength(3);
      expect(okRes[0]!.rows).toEqual([{ name: "a" }]);
      expect(okRes[1]!.rowsWritten).toBe(1);
      expect(okRes[2]!.rows).toEqual([{ cnt: 2 }]);

      // Second statement violates UNIQUE(name) -> entire transaction MUST roll back
      await expect(
        client.transaction([
          { sql: "INSERT INTO items (name, score) VALUES (?1, ?2)", params: ["c", 3] },
          { sql: "INSERT INTO items (name, score) VALUES (?1, ?2)", params: ["a", 4] },
        ]),
      ).rejects.toThrow();

      const afterRollback = await client.query<{ name: string }>(
        "SELECT name FROM items ORDER BY name",
      );
      expect(afterRollback.map((r) => r.name)).toEqual(["a", "b"]);

      // 101 statements rejected with TypeError on both Edge v1 and D1
      const tooMany = Array.from({ length: 101 }, (_, i) => ({
        sql: "SELECT ?1 AS n",
        params: [i],
      }));
      await expect(client.transaction(tooMany)).rejects.toThrow(TypeError);
    });

    test("rejects out-of-range integer outputs (9007199254740992) and distinguishes D1 post-commit errors", async () => {
      const { client } = await setup();
      let caught: unknown;
      try {
        await client.query("SELECT ?1 + 1 AS v", [Number.MAX_SAFE_INTEGER]);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(EdgeSqlError);
      expect((caught as EdgeSqlError).name).toBe("numeric_out_of_range");

      // Transaction with a write + out-of-range result:
      // Edge rolls back (committed: false), D1 signals EdgeSqlPostCommitError (committed: true)
      let txErr: unknown;
      try {
        await client.transaction([
          { sql: "INSERT INTO items (name) VALUES (?1)", params: ["overflow-test"] },
          { sql: "SELECT ?1 + 1 AS v", params: [Number.MAX_SAFE_INTEGER] },
        ]);
      } catch (err) {
        txErr = err;
      }
      expect(txErr).toBeInstanceOf(EdgeSqlError);
      expect((txErr as EdgeSqlError).name).toBe("numeric_out_of_range");
      if (runtime === "edge-v1") {
        expect((txErr as EdgeSqlError).committed).toBe(false);
        expect(await client.query("SELECT * FROM items")).toEqual([]);
      } else {
        expect(txErr).toBeInstanceOf(EdgeSqlPostCommitError);
        expect((txErr as EdgeSqlPostCommitError).committed).toBe(true);
      }
    });
  });
}

describe("Strict Edge SQLiteDatabase/1.0.0 & D1 conformance mocks", () => {
  test("Edge mock enforces rollback-only query, -0 normalization, placeholders, duplicate cols, and forbidden SQL", async () => {
    const { db, close } = await createMockEdgeSqlite({ schemaSql: SCHEMA_SQL });
    cleanups.push(close);

    expect("prepare" in db).toBe(false);

    // Writing through query() MUST roll back and report rowsWritten: 0
    const res = await db.query("INSERT INTO items (name) VALUES (?1) RETURNING id", ["ephemeral"]);
    expect(res.rowsWritten).toBe(0);
    expect(res.rows).toHaveLength(1);
    expect((await db.query("SELECT * FROM items")).rows).toEqual([]);

    // Raw Edge mock normalizes -0 to +0 per SQLiteDatabase/1.0.0 §6
    const negZero = await db.query("SELECT ?1 AS z", [-0]);
    expect(Object.is(negZero.rows[0]!.z, 0)).toBe(true);

    // Placeholders: named, mixed, gaps, and count mismatch -> sql_error
    await expect(db.query("SELECT :a AS x", [1])).rejects.toThrow(EdgeSqlError);
    await expect(db.query("SELECT ?, ?2", [1, 2])).rejects.toThrow(EdgeSqlError);
    await expect(db.query("SELECT ?2 AS x", [1, 2])).rejects.toThrow(EdgeSqlError);
    await expect(db.query("SELECT ?1 AS x", [])).rejects.toThrow(EdgeSqlError);

    // Duplicate column names -> sql_error
    await expect(db.query("SELECT 1 AS a, 2 AS a")).rejects.toThrow(EdgeSqlError);

    // Rejects multi-statement, tx control, DDL, admin PRAGMA, system catalog access
    await expect(db.execute("SELECT 1; SELECT 2")).rejects.toThrow(EdgeSqlError);
    await expect(db.query("BEGIN")).rejects.toThrow(EdgeSqlError);
    await expect(db.query("PRAGMA table_info(items)")).rejects.toThrow(EdgeSqlError);
    await expect(db.query("SELECT * FROM sqlite_schema")).rejects.toThrow(EdgeSqlError);
    await expect(db.execute("CREATE TABLE forbidden (id INTEGER PRIMARY KEY)")).rejects.toThrow(
      EdgeSqlError,
    );

    // Raw transaction rejects 0 statements or unknown keys with TypeError
    await expect(db.transaction([])).rejects.toThrow(TypeError);
    await expect(db.transaction([{ sql: "SELECT 1", extra: true } as never])).rejects.toThrow(
      TypeError,
    );
  });

  test("D1 mock emits Cloudflare JS byte-array BLOBs and client refuses missing batch()", async () => {
    const { db, close } = await createMockD1Database({ schemaSql: SCHEMA_SQL });
    cleanups.push(close);

    await db
      .prepare("INSERT INTO items (name, payload) VALUES (?1, ?2)")
      .bind("blob-row", new Uint8Array([0, 1, 2, 131, 255]))
      .run();

    // Raw D1 mock returns JS number[] array (matching live Cloudflare D1)
    const rawFirst = await db
      .prepare("SELECT payload FROM items WHERE name = ?1")
      .bind("blob-row")
      .first<{ payload: unknown }>();
    expect(Array.isArray(rawFirst?.payload)).toBe(true);
    expect(rawFirst?.payload).toEqual([0, 1, 2, 131, 255]);

    // EdgeSqliteClient normalizes D1's number[] BLOB to EdgeSqlBlobValue!
    const client = createEdgeSqliteClient(db);
    const norm = await client.queryFirst<{ payload: unknown }>(
      "SELECT payload FROM items WHERE name = ?1",
      ["blob-row"],
    );
    expect(norm?.payload).toEqual({ encoding: "base64", data: "AAECg/8=" });

    const noBatchD1 = {
      prepare() {
        return {
          bind() {
            return this;
          },
          async first() {
            return null;
          },
          async all() {
            return { results: [] };
          },
          async run() {
            return { meta: { changes: 0 } };
          },
        };
      },
    };
    const noBatchClient = createEdgeSqliteClient(noBatchD1);
    await expect(noBatchClient.transaction([{ sql: "SELECT 1" }])).rejects.toThrow(TypeError);
  });
});
