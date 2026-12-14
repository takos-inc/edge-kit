import { describe, expect, test } from "bun:test";
import {
  DEFAULT_CSP,
  getCanonicalOrigin,
  jsonResponse,
  problemResponse,
  readBoundedBytes,
  readBoundedJson,
  safeDecodePathParam,
  withSecurityHeaders,
} from "../src/http.js";

describe("HTTP security headers, bounded streaming readers, path decoding & RFC 9457", () => {
  test("withSecurityHeaders applies strict defaults, preserves Set-Cookie, and handles 204", () => {
    const baseHeaders = new Headers();
    baseHeaders.append("Set-Cookie", "a=1; HttpOnly");
    baseHeaders.append("Set-Cookie", "b=2; HttpOnly");
    const res = withSecurityHeaders(new Response("ok", { status: 200, headers: baseHeaders }), {
      strictTransportSecurity: "max-age=31536000; includeSubDomains",
    });

    expect(res.headers.get("Content-Security-Policy")).toBe(DEFAULT_CSP);
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("X-Frame-Options")).toBe("DENY");
    expect(res.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(res.headers.get("Strict-Transport-Security")).toBe(
      "max-age=31536000; includeSubDomains",
    );
    expect(res.headers.getSetCookie()).toEqual(["a=1; HttpOnly", "b=2; HttpOnly"]);

    const noContent = withSecurityHeaders(new Response(null, { status: 204 }));
    expect(noContent.status).toBe(204);
    expect(noContent.body).toBeNull();
  });

  test("readBoundedBytes enforces streaming byte cap even with spoofed or omitted Content-Length", async () => {
    let chunksPulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled++;
        if (chunksPulled <= 10) {
          controller.enqueue(new Uint8Array(100).fill(65));
        } else {
          controller.close();
        }
      },
    });

    // Spoofed small Content-Length: 5 on a 1000-byte stream MUST still stop at maxBytes=250!
    const spoofed = new Request("https://example.com/upload", {
      method: "POST",
      headers: { "Content-Length": "5" },
      body: stream,
    });
    const res = await readBoundedBytes(spoofed, 250);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.status).toBe(413);
    expect(chunksPulled).toBeLessThanOrEqual(3);

    // Exact boundary passes
    const exact = new Request("https://example.com/ok", { method: "POST", body: "12345" });
    const okRes = await readBoundedBytes(exact, 5);
    expect(okRes.ok).toBe(true);
    if (okRes.ok) expect(new TextDecoder().decode(okRes.bytes)).toBe("12345");

    // Oversized declared Content-Length fails fast with 413
    const declaredBig = new Request("https://example.com/big", {
      method: "POST",
      headers: { "Content-Length": "99999" },
      body: "tiny",
    });
    const fastFail = await readBoundedBytes(declaredBig, 100);
    expect(fastFail.ok).toBe(false);
    if (!fastFail.ok) expect(fastFail.status).toBe(413);

    // Negative maxBytes throws RangeError
    await expect(readBoundedBytes(new Request("https://example.com"), -1)).rejects.toThrow(
      RangeError,
    );
  });

  test("readBoundedJson parses valid JSON and rejects invalid UTF-8, invalid JSON, and oversized bodies", async () => {
    const ok = await readBoundedJson<{ hello: string }>(
      new Request("https://example.com", {
        method: "POST",
        body: JSON.stringify({ hello: "world" }),
      }),
      1024,
    );
    expect(ok).toEqual({ ok: true, data: { hello: "world" } });

    const badJson = await readBoundedJson(
      new Request("https://example.com", { method: "POST", body: "{not json" }),
      1024,
    );
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) expect(badJson.status).toBe(400);

    const badUtf8 = await readBoundedJson(
      new Request("https://example.com", {
        method: "POST",
        body: new Uint8Array([0xff, 0xfe, 0xfd]),
      }),
      1024,
    );
    expect(badUtf8.ok).toBe(false);
    if (!badUtf8.ok) expect(badUtf8.status).toBe(400);

    const tooBig = await readBoundedJson(
      new Request("https://example.com", {
        method: "POST",
        body: JSON.stringify({ x: "a".repeat(200) }),
      }),
      50,
    );
    expect(tooBig.ok).toBe(false);
    if (!tooBig.ok) expect(tooBig.status).toBe(413);
  });

  test("safeDecodePathParam decodes valid params and returns { ok: false } on malformed %", () => {
    expect(safeDecodePathParam("hello%20world")).toEqual({ ok: true, value: "hello world" });
    expect(safeDecodePathParam("%E3%81%93%E3%82%93%E3%81%AB%E3%81%A1%E3%81%AF")).toEqual({
      ok: true,
      value: "こんにちは",
    });
    expect(safeDecodePathParam("%E0%A4%A").ok).toBe(false);
    expect(safeDecodePathParam("%ZZ").ok).toBe(false);
  });

  test("jsonResponse, problemResponse (RFC 9457), and getCanonicalOrigin", async () => {
    const j = jsonResponse({ ok: true }, 201);
    expect(j.status).toBe(201);
    expect(j.headers.get("Content-Type")).toBe("application/json; charset=utf-8");
    expect(j.headers.get("Cache-Control")).toBe("no-store");
    expect(j.headers.get("X-Frame-Options")).toBe("DENY");
    expect(await j.json()).toEqual({ ok: true });

    const p = problemResponse({
      status: 400,
      title: "Bad Request",
      detail: "Malformed slug parameter",
      instance: "/api/items/%E0%A4%A",
      code: "invalid_path_param",
    });
    expect(p.status).toBe(400);
    expect(p.headers.get("Content-Type")).toBe("application/problem+json; charset=utf-8");
    expect(p.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(await p.json()).toEqual({
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Malformed slug parameter",
      instance: "/api/items/%E0%A4%A",
      code: "invalid_path_param",
    });

    const req = new Request("https://internal.local/api");
    expect(getCanonicalOrigin(req, "https://public.example.com/app")).toBe(
      "https://public.example.com",
    );
    expect(getCanonicalOrigin(req, "not-a-url")).toBe("https://internal.local");

    // Bodyless Fetch statuses (1xx, 204, 205, 304) rejected by jsonResponse & problemResponse
    for (const bodyless of [100, 199, 204, 205, 304]) {
      expect(() => problemResponse({ status: bodyless, title: "No Body" })).toThrow(RangeError);
      expect(() => jsonResponse({ ok: true }, bodyless)).toThrow(RangeError);
    }
  });
});
