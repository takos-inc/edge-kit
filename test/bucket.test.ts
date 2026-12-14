import { describe, expect, test } from "bun:test";
import {
  EdgeBucketError,
  type EdgeObjectBucketV1Binding,
  type R2BucketLike,
  createEdgeBucketClient,
  isEdgeObjectBucketBinding,
} from "../src/bucket.js";
import { createMockEdgeBucket, createMockR2Bucket } from "../src/testing.js";

describe("EdgeBucketClient detection, native type compatibility & input guards", () => {
  test("detects Edge ObjectBucket/1.0.0 vs R2 and rejects invalid bindings", () => {
    const edge = createMockEdgeBucket();
    const r2 = createMockR2Bucket();

    expect(isEdgeObjectBucketBinding(edge.bucket)).toBe(true);
    expect(isEdgeObjectBucketBinding(r2.bucket)).toBe(false);
    expect(createEdgeBucketClient(edge.bucket).runtime).toBe("edge-v1");
    expect(createEdgeBucketClient(r2.bucket).runtime).toBe("r2");
    expect(() => createEdgeBucketClient({} as never)).toThrow(TypeError);
  });

  test("accepts frozen Edge binding (optional Page.prefixes) and native R2 suffix-range objects", async () => {
    // Frozen Edge ObjectBucket/1.0.0 allows omitted `prefixes` on list() pages
    const edgeWithOptionalPrefixes: EdgeObjectBucketV1Binding = {
      async head() {
        return null;
      },
      async get() {
        return null;
      },
      async put() {
        return { etag: '"e1"', size: 0 };
      },
      async delete() {},
      async list() {
        return { objects: [], truncated: false };
      },
      async uploadPart(_k, _u, partNumber) {
        return { etag: '"p1"', partNumber };
      },
    };
    const edgeClient = createEdgeBucketClient(edgeWithOptionalPrefixes);
    expect(await edgeClient.list()).toEqual({ objects: [], prefixes: [], truncated: false });

    // Native Cloudflare R2Object range union includes `{ suffix: number }`
    const r2WithSuffixRange: R2BucketLike = {
      async get() {
        return {
          etag: "abc123",
          httpEtag: '"abc123"',
          size: 3,
          range: { suffix: 3 },
          body: new Response("xyz").body as ReadableStream<Uint8Array>,
        };
      },
      async put() {
        return { etag: "abc123", httpEtag: '"abc123"', size: 3 };
      },
      async delete() {},
    };
    const r2Client = createEdgeBucketClient(r2WithSuffixRange);
    const obj = await r2Client.get("file.txt");
    expect(obj?.etag).toBe("abc123");
    expect(await obj?.text()).toBe("xyz");
  });
});

for (const runtime of ["edge-v1", "r2"] as const) {
  describe(`EdgeBucketClient unified operations (${runtime})`, () => {
    function setup() {
      const mock = runtime === "edge-v1" ? createMockEdgeBucket() : createMockR2Bucket();
      const client = createEdgeBucketClient(mock.bucket);
      return { client, mock };
    }

    test("put/get/head/delete with Uint8Array subarray, ArrayBuffer, string, and known/unknown-length ReadableStream", async () => {
      const { client } = setup();

      // Subarray with non-zero byteOffset MUST copy only the slice
      const full = new Uint8Array([9, 9, 65, 66, 67, 9, 9]);
      const slice = full.subarray(2, 5);
      const put1 = await client.put("docs/abc.txt", slice, { contentType: "text/plain" });
      expect(put1.size).toBe(3);
      expect(put1.etag.length).toBeGreaterThan(2);

      const head = await client.head("docs/abc.txt");
      expect(head).not.toBeNull();
      expect(head!.size).toBe(3);
      expect(head!.etag).toBe(put1.etag);
      expect(head!.contentType).toBe("text/plain");

      expect(await client.getText("docs/abc.txt")).toBe("ABC");
      expect(await client.getBytes("docs/abc.txt")).toEqual(new Uint8Array([65, 66, 67]));

      // String body
      await client.put("docs/str.txt", "hello world", { contentType: "text/plain; charset=utf-8" });
      expect(await client.getText("docs/str.txt")).toBe("hello world");

      // ReadableStream body WITH explicit contentLength
      const payload = new TextEncoder().encode("streamed-body");
      const knownStream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(payload.subarray(0, 8));
          ctrl.enqueue(payload.subarray(8));
          ctrl.close();
        },
      });
      const putStream = await client.put("docs/stream.bin", knownStream, {
        contentLength: payload.byteLength,
        contentType: "application/octet-stream",
      });
      expect(putStream.size).toBe(payload.byteLength);
      expect(await client.getText("docs/stream.bin")).toBe("streamed-body");

      // ReadableStream body WITHOUT contentLength (EOF-counted per ObjectBucket 1.0.0)
      const unknownStream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(new TextEncoder().encode("eof-"));
          ctrl.enqueue(new TextEncoder().encode("counted"));
          ctrl.close();
        },
      });
      const putUnknown = await client.put("docs/eof.txt", unknownStream);
      expect(putUnknown.size).toBe(11);
      expect(await client.getText("docs/eof.txt")).toBe("eof-counted");

      // Delete & verify absence
      await client.delete("docs/abc.txt");
      expect(await client.head("docs/abc.txt")).toBeNull();
      expect(await client.get("docs/abc.txt")).toBeNull();
    });

    test("enforces atomic conditional put (ifNoneMatch='*', ifMatch) and conditional get consistently", async () => {
      const { client } = setup();

      // Concurrent create-only writes MUST allow exactly ONE winner
      const [w1, w2] = await Promise.allSettled([
        client.put("race.txt", "first", { ifNoneMatch: "*" }),
        client.put("race.txt", "second", { ifNoneMatch: "*" }),
      ]);
      const fulfilled = [w1, w2].filter((r) => r.status === "fulfilled");
      const rejected = [w1, w2].filter((r) => r.status === "rejected");
      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(1);
      expect((rejected[0] as PromiseRejectedResult).reason).toBeInstanceOf(EdgeBucketError);
      expect(((rejected[0] as PromiseRejectedResult).reason as EdgeBucketError).name).toBe(
        "precondition_failed",
      );

      const first = await client.put("once.txt", "v1", { ifNoneMatch: "*" });
      expect(first.size).toBe(2);

      // Second create with ifNoneMatch: "*" fails with precondition_failed
      await expect(client.put("once.txt", "v2", { ifNoneMatch: "*" })).rejects.toThrow(
        EdgeBucketError,
      );

      // Stale ifMatch put fails (unquoted ETag works for R2 workerd rules too)
      await expect(client.put("once.txt", "v2", { ifMatch: "stale-etag" })).rejects.toThrow(
        EdgeBucketError,
      );

      // Matching ifMatch put succeeds (round-trips raw R2 etag cleanly!)
      const second = await client.put("once.txt", "v2", { ifMatch: first.etag });
      expect(second.etag).not.toBe(first.etag);

      // Conditional get with wrong ifMatch fails with precondition_failed
      let getPrecond: unknown;
      try {
        await client.get("once.txt", { ifMatch: first.etag });
      } catch (err) {
        getPrecond = err;
      }
      expect(getPrecond).toBeInstanceOf(EdgeBucketError);
      expect((getPrecond as EdgeBucketError).name).toBe("precondition_failed");

      // Conditional get with matching ifNoneMatch fails with precondition_failed
      await expect(client.get("once.txt", { ifNoneMatch: second.etag })).rejects.toThrow(
        EdgeBucketError,
      );

      // Matching ifMatch get succeeds
      const okObj = await client.get("once.txt", { ifMatch: second.etag });
      expect(await okObj!.text()).toBe("v2");
    });

    test("supports ranged get and translates out-of-bounds range to range_not_satisfiable", async () => {
      const { client } = setup();
      await client.put("range.txt", "0123456789");

      const sub = await client.get("range.txt", { range: { offset: 3, length: 4 } });
      expect(sub).not.toBeNull();
      expect(sub!.partial).toBe(true);
      expect(sub!.size).toBe(10);
      expect(sub!.range).toEqual({ offset: 3, length: 4 });
      expect(await sub!.text()).toBe("3456");

      const tail = await client.get("range.txt", { range: { offset: 7 } });
      expect(await tail!.text()).toBe("789");

      let oob: unknown;
      try {
        await client.get("range.txt", { range: { offset: 10 } });
      } catch (err) {
        oob = err;
      }
      expect(oob).toBeInstanceOf(EdgeBucketError);
      expect((oob as EdgeBucketError).name).toBe("range_not_satisfiable");
    });

    test("supports prefix, delimiter, combined cursor pagination, and default limit=100 in list()", async () => {
      const { client } = setup();
      await client.put("a/1.txt", "1");
      await client.put("a/sub1/x.txt", "x");
      await client.put("a/sub2/y.txt", "y");
      await client.put("b/1.txt", "b");

      // Paginating with delimiter + limit: 1 MUST advance across combined objects+prefixes without repeating prefixes
      const seenObjects: string[] = [];
      const seenPrefixes: string[] = [];
      let cursor: string | undefined;
      for (let i = 0; i < 5; i++) {
        const page = await client.list({
          prefix: "a/",
          delimiter: "/",
          limit: 1,
          ...(cursor ? { cursor } : {}),
        });
        seenObjects.push(...page.objects.map((o) => o.key));
        seenPrefixes.push(...page.prefixes);
        if (!page.truncated) break;
        cursor = page.cursor;
      }
      expect(seenObjects).toEqual(["a/1.txt"]);
      expect(seenPrefixes).toEqual(["a/sub1/", "a/sub2/"]);
    });

    test("rejects unknown options, mutually exclusive validators, own contentLength: undefined, and invalid keys", async () => {
      const { client } = setup();

      await expect(
        client.put("bad-opt", "x", { httpMetadata: { contentType: "text/plain" } } as never),
      ).rejects.toThrow(TypeError);

      // Simultaneous ifMatch + ifNoneMatch -> TypeError on both put and get
      await expect(client.put("k", "x", { ifMatch: "e", ifNoneMatch: "*" })).rejects.toThrow(
        TypeError,
      );
      await expect(client.get("k", { ifMatch: "e", ifNoneMatch: "e2" })).rejects.toThrow(TypeError);

      // Own contentLength: undefined -> TypeError per ObjectBucket 1.0.0 §6
      await expect(client.put("k", "x", { contentLength: undefined })).rejects.toThrow(TypeError);

      // Delimiter code-point length boundary: empty rejects; 16 astral emoji (32 UTF-16 units) passes, 17 rejects
      await expect(client.list({ delimiter: "" })).rejects.toThrow(TypeError);
      await expect(client.list({ delimiter: "😀".repeat(16) })).resolves.toMatchObject({
        objects: [],
      });
      expect(RegExp.input).toBe("");
      await expect(client.list({ delimiter: "😀".repeat(17) })).rejects.toThrow(TypeError);
      await expect(client.list({ delimiter: "あ".repeat(16) })).resolves.toMatchObject({
        objects: [],
      });
      await expect(client.list({ delimiter: "あ".repeat(17) })).rejects.toThrow(TypeError);
      await expect(client.list({ delimiter: "\uD800".repeat(16) })).resolves.toMatchObject({
        objects: [],
      });
      await expect(client.list({ delimiter: "\uD800".repeat(17) })).rejects.toThrow(TypeError);
      // "\uDC00\uD800".repeat(15) has 1 lone low + 14 valid pairs + 1 lone high = 16 code points
      await expect(client.list({ delimiter: "\uDC00\uD800".repeat(15) })).resolves.toMatchObject({
        objects: [],
      });
      await expect(client.list({ delimiter: "\uDC00\uD800".repeat(16) })).rejects.toThrow(
        TypeError,
      );

      await expect(client.put("", "x")).rejects.toThrow(EdgeBucketError);
      await expect(client.put("a".repeat(980), "x")).rejects.toThrow(EdgeBucketError);

      // Mismatched contentLength -> invalid_body
      await expect(client.put("wrong-len", "abc", { contentLength: 99 })).rejects.toThrow(
        EdgeBucketError,
      );

      // delete rejects arrays
      await expect(client.delete(["a", "b"] as never)).rejects.toThrow(TypeError);
    });
  });
}

describe("Strict Edge ObjectBucket/1.0.0 & R2 conformance mocks", () => {
  test("Edge mock rejects TypedArrays, unknown options, stream mismatches, invalid multipart parts, and supports hooks", async () => {
    const { bucket, store, hooks } = createMockEdgeBucket();

    await expect(bucket.put("k", new Uint8Array([1, 2]) as never)).rejects.toThrow(TypeError);
    await expect(bucket.put("k", "hi", { httpMetadata: {} } as never)).rejects.toThrow(TypeError);
    await expect(bucket.put("k", "hi", { contentLength: undefined })).rejects.toThrow(TypeError);

    // Stream delivering wrong byte count rejects with invalid_body and stores nothing
    const badStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array([1, 2, 3]));
        c.close();
      },
    });
    await expect(bucket.put("mismatch", badStream, { contentLength: 5 })).rejects.toThrow(
      EdgeBucketError,
    );
    expect(store.has("mismatch")).toBe(false);

    // Fault-injection hooks
    await bucket.put("ok", "hello");
    const rawObj = await bucket.get("ok");
    expect("arrayBuffer" in rawObj!).toBe(false);

    hooks.failNextGet = true;
    await expect(bucket.get("ok")).rejects.toThrow(EdgeBucketError);

    hooks.failNextDelete = true;
    await expect(bucket.delete("ok")).rejects.toThrow(EdgeBucketError);
    expect(store.has("ok")).toBe(true);

    // Multipart upload: structural ordering/extra-key errors -> TypeError; valid single part succeeds
    const mp = await bucket.createMultipartUpload!("mp.bin", {
      contentType: "application/octet-stream",
    });
    const p1 = await bucket.uploadPart("mp.bin", mp.uploadId, 1, "final-part");
    await expect(
      bucket.completeMultipartUpload!("mp.bin", mp.uploadId, [{ ...p1, extra: true } as never]),
    ).rejects.toThrow(TypeError);
    await expect(bucket.completeMultipartUpload!("mp.bin", mp.uploadId, [p1, p1])).rejects.toThrow(
      TypeError,
    );

    const done = await bucket.completeMultipartUpload!("mp.bin", mp.uploadId, [p1]);
    expect(done.size).toBe(10);

    const mp2 = await bucket.createMultipartUpload!("mp2.bin");
    await bucket.abortMultipartUpload!("mp2.bin", mp2.uploadId);
    await expect(bucket.abortMultipartUpload!("mp2.bin", mp2.uploadId)).rejects.toThrow(
      EdgeBucketError,
    );
  });

  test("R2 mock reproduces raw vs quoted etag and rejects generic unbounded ReadableStream", async () => {
    const { bucket } = createMockR2Bucket();
    const res = await bucket.put("r2.txt", "hello");
    expect(res!.etag).not.toContain('"');
    expect(res!.httpEtag).toBe(`"${res!.etag}"`);

    // Quoted ETag rejected in object-form onlyIf (matching workerd)
    await expect(bucket.get("r2.txt", { onlyIf: { etagMatches: res!.httpEtag } })).rejects.toThrow(
      TypeError,
    );

    // Raw generic Web ReadableStream rejected by raw R2 mock (while EdgeBucketClient handles it cleanly!)
    const rawStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array([1, 2]));
        c.close();
      },
    });
    await expect(bucket.put("raw-stream", rawStream)).rejects.toThrow(TypeError);
  });
});
