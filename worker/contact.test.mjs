// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors

import assert from "node:assert/strict";
import { readdirSync, statSync } from "node:fs";
import { test } from "node:test";
import { handleRequest } from "./handler.mjs";

const site = "https://polaris-id.org";
const valid = { name: "Ada", email: "ada+test@example.org", message: "Hello", website: "" };
const inbox = "inbox@example.invalid";
const ip = "192.0.2.5";

class FakeEmailMessage {
  constructor(from, to, raw) {
    this.from = from;
    this.to = to;
    this.raw = raw;
  }
}

function post(body = JSON.stringify(valid)) {
  return new Request(site + "/api/contact", {
    method: "POST",
    headers: { Origin: site, "Content-Type": "application/json", "CF-Connecting-IP": ip },
    body,
    duplex: "half",
  });
}

function submission(fields) {
  return post(JSON.stringify({ ...valid, ...fields }));
}

// All API replies use the same privacy headers and reveal only success or failure.
async function check(request, status, overrides = {}) {
  const sent = [];
  const env = {
    CONTACT_TO: inbox,
    CONTACT_MAIL: { async send(mail) { sent.push(mail); } },
    ...overrides,
  };
  const response = await handleRequest(request, env, FakeEmailMessage);
  assert.equal(response.status, status);
  assert.deepEqual(await response.json(), { ok: status === 200 });
  assert.equal(response.headers.get("Content-Type"), "application/json");
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.equal(response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(response.headers.get("Referrer-Policy"), "no-referrer");
  assert.equal(response.headers.get("Content-Security-Policy"), "default-src 'none'; frame-ancestors 'none'");
  if (status === 405) assert.equal(response.headers.get("Allow"), "POST");
  if (status !== 200) assert.equal(sent.length, 0);
  return sent;
}

test("non-API misses keep the static asset response", async () => {
  const request = new Request(site + "/missing");
  const page = new Response("static", { status: 404 });
  const env = { ASSETS: { fetch(req) { assert.equal(req, request); return page; } } };
  assert.equal(await handleRequest(request, env, FakeEmailMessage), page);
});

async function media(range, file, extra = {}, path = "/vigil.mp3", method = "GET") {
  const headers = new Headers(extra);
  if (range) headers.set("Range", range);
  const request = new Request(site + path, { method, headers });
  const env = { ASSETS: { fetch(req) { assert.equal(req, request); return file; } } };
  return handleRequest(request, env, FakeEmailMessage);
}

test("the first two bytes give the exact length of every deployed film and sound file", async () => {
  const root = new URL("../site/", import.meta.url);
  const files = readdirSync(root, { recursive: true }).filter(file => /\.(mp4|mp3)$/.test(file));
  assert.ok(files.length >= 4);
  for (const path of files) {
    const size = statSync(new URL(path, root)).size;
    const type = path.endsWith(".mp3") ? "audio/mpeg" : "video/mp4";
    // A binding response without Content-Length must not be read to the end.
    let cancelled = false;
    const source = new ReadableStream({
      start(controller) { controller.enqueue(new Uint8Array([3, 7, 8, 9])); },
      cancel() { cancelled = true; },
    });
    const file = new Response(source, { headers: { "Content-Type": type, "X-Content-Type-Options": "nosniff" } });
    const part = await media("bytes=0-1", file, {}, "/" + path.replaceAll("\\", "/") + "?test");
    assert.equal(part.status, 206, path);
    assert.equal(part.headers.get("Content-Range"), `bytes 0-1/${size}`, path);
    assert.equal(part.headers.get("Content-Length"), "2");
    assert.equal(part.headers.get("Content-Type"), type);
    assert.equal(part.headers.get("Accept-Ranges"), "bytes");
    assert.equal(part.headers.get("X-Content-Type-Options"), "nosniff");
    assert.deepEqual(new Uint8Array(await part.arrayBuffer()), new Uint8Array([3, 7]));
    assert.ok(cancelled);
  }
});

function recording() {
  const source = new ReadableStream({
    start(controller) {
      for (const chunk of ["012", "345", "6789"]) controller.enqueue(new TextEncoder().encode(chunk));
      controller.close();
    },
  });
  return new Response(source, { headers: { "Content-Type": "audio/mpeg", "Content-Length": "10", ETag: '"A"' } });
}

test("playback can start, seek across chunks and read the tail of a recording", async () => {
  for (const [range, span, body] of [
    ["0-", "0-9", "0123456789"], ["2-7", "2-7", "234567"], ["-3", "7-9", "789"],
    ["6-", "6-9", "6789"], ["9-85", "9-9", "9"], ["3-3", "3-3", "3"],
  ]) {
    const res = await media("bytes=" + range, recording(), { "If-Range": '"A"' });
    assert.equal(res.status, 206);
    assert.equal(res.headers.get("Content-Range"), "bytes " + span + "/10");
    assert.equal(res.headers.get("Content-Length"), String(body.length));
    assert.equal(await res.text(), body);
  }
});

test("full downloads stay intact and a stale validator cannot splice different edits", async () => {
  for (const [range, fields] of [
    [null], ["items=3-8"], ["bytes=-"], ["bytes=0-2,5-6"],
    ["bytes=0-1", { "If-Range": '"B"' }], ["bytes=0-1", { "If-Range": 'W/"A"' }],
  ]) {
    const res = await media(range, recording(), fields);
    assert.equal(res.status, 200);
    assert.equal(await res.text(), "0123456789");
  }
  const head = new Response(null, { headers: recording().headers });
  const res = await media("bytes=0-1", head, {}, "/vigil.mp3", "HEAD");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Content-Length"), "10");
  assert.equal(res.body, null);
});

test("out-of-bounds media ranges are empty and native partial and missing responses pass through", async () => {
  for (const range of ["10-", "-0", "7-1", "999999999999999999999999-"]) {
    const res = await media("bytes=" + range, recording());
    assert.equal(res.status, 416);
    assert.equal(res.headers.get("Content-Range"), "bytes */10");
    assert.equal(await res.text(), "");
  }
  for (const status of [206, 304, 404]) {
    const asset = new Response(null, { status });
    assert.equal(await media("bytes=0-1", asset), asset);
  }
});

for (const path of ["/api/", "/api/contact/", "/api/other"]) {
  test(`unknown path ${path} returns JSON 404`, () => check(new Request(site + path, { method: "POST" }), 404));
}
for (const method of ["GET", "OPTIONS", "PUT", "DELETE", "HEAD", "PATCH"]) {
  test(`refuses ${method} on the contact endpoint`, () => check(new Request(site + "/api/contact", { method }), 405));
}

for (const origin of [site, "https://www.polaris-id.org", "https://polaris-id.e-khaklin.workers.dev"]) {
  test(`accepts ${origin} without a rate limiter`, async () => {
    const request = post();
    request.headers.set("Origin", origin);
    request.headers.set("Content-Type", "Application/JSON; charset=utf-8");
    assert.equal((await check(request, 200)).length, 1);
  });
}

for (const origin of [null, "null", "http://polaris-id.org", site + ".example.org", "https://other.e-khaklin.workers.dev"]) {
  test(`refuses ${origin === null ? "missing origin" : "origin " + origin}`, () => {
    const request = post();
    if (origin === null) request.headers.delete("Origin");
    else request.headers.set("Origin", origin);
    return check(request, 403);
  });
}

for (const type of [null, "text/plain", "application/x-www-form-urlencoded", "application/jsonp"]) {
  test(`refuses ${type || "missing Content-Type"}`, () => {
    const request = post();
    if (type === null) request.headers.delete("Content-Type");
    else request.headers.set("Content-Type", type);
    return check(request, 415);
  });
}

test("refuses an oversized declared length before parsing", () => {
  const request = post();
  request.headers.set("Content-Length", "16385");
  return check(request, 413);
});

const fullBody = JSON.stringify(valid).padEnd(16384);
test("accepts exactly 16 KiB", async () => {
  assert.equal((await check(post(fullBody), 200)).length, 1);
});

test("refuses an oversized stream even with a short declared length", () => {
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(fullBody));
      controller.enqueue(new Uint8Array([32]));
      controller.close();
    },
  });
  const request = post(stream);
  request.headers.set("Content-Length", "12");
  return check(request, 413);
});

test("counts bytes before parsing even without a declared length", () =>
  check(submission({ message: "🌐".repeat(4200) }), 413));

test("refuses a missing body", () => check(post(null), 400));
test("refuses invalid UTF-8 in a field", () => {
  const bytes = Buffer.from(JSON.stringify(valid));
  bytes[bytes.indexOf("Ada")] = 255;
  return check(post(bytes), 400);
});
for (const body of ["", "{", "null", "[]", "42", '"text"']) {
  test(`refuses invalid submission ${JSON.stringify(body)}`, () => check(post(body), 400));
}

for (const field of ["name", "email", "message"]) {
  for (const [reason, value] of [["missing", undefined], ["non-string", ["a"]], ["empty", ""], ["blank", "   "]]) {
    test(`refuses ${reason} ${field}`, () => check(submission({ [field]: value }), 400));
  }
}
for (const [reason, fields] of [
  ["101-character name", { name: "a".repeat(101) }],
  ["5001-character message", { message: "a".repeat(5001) }],
  ["255-character email", { email: "a".repeat(249) + "@b.org" }],
  ["email without @", { email: "ada.example.org" }],
  ["email with multiple @ signs", { email: "a@b@example.org" }],
  ["email without a domain dot", { email: "ada@example" }],
  ["email with no local part", { email: "@example.org" }],
  ["email with no domain", { email: "ada@" }],
  ["email with no domain suffix", { email: "ada@example." }],
  ["space in local part", { email: "a da@example.org" }],
  ["space in domain", { email: "ada@exam ple.org" }],
  ["address list syntax", { email: "a,b@example.org" }],
]) {
  test("refuses " + reason, () => check(submission(fields), 400));
}

for (const field of ["name", "email"]) {
  for (const control of ["\r", "\n", "\t", "\0", "\x7f", "\x85"]) {
    test(`refuses control U+${control.charCodeAt(0).toString(16)} in ${field}`, () =>
      check(submission({ [field]: control + valid[field] }), 400));
  }
  test(`refuses an injected header in ${field}`, () =>
    check(submission({ [field]: valid[field] + "\r\nBcc: other@example.org" }), 400));
}

test("accepts maximum lengths after trimming", async () => {
  const fields = { name: " a".repeat(50) + "a ", email: "a".repeat(248) + "@b.org", message: "b".repeat(5000) };
  assert.equal((await check(submission(fields), 200)).length, 1);
});

test("a filled honeypot answers exactly like success without sending", async () => {
  assert.deepEqual(await check(submission({ website: "https://example.org" }), 200), []);
  assert.deepEqual(await check(post('{"website":" " }'), 200, { CONTACT_TO: undefined }), []);
});

test("the limiter uses CF-Connecting-IP and refuses the fourth request", async () => {
  const keys = [];
  const env = { CONTACT_LIMIT: { async limit({ key }) {
    keys.push(key);
    return { success: keys.length <= 3 };
  } } };
  for (let n = 0; n < 3; n++) assert.equal((await check(post(), 200, env)).length, 1);
  await check(post(), 429, env);
  assert.deepEqual(keys, [ip, ip, ip, ip]);
});

test("a failing rate limiter returns 503", () => check(post(), 503, {
  CONTACT_LIMIT: { async limit() { throw new Error("unavailable"); } },
}));
test("missing CONTACT_TO returns 503", () => check(post(), 503, { CONTACT_TO: undefined }));
test("blank CONTACT_TO returns 503", () => check(post(), 503, { CONTACT_TO: " " }));
test("missing CONTACT_MAIL returns 503", () => check(post(), 503, { CONTACT_MAIL: undefined }));
test("a send failure returns 503 without exposing details", () => check(post(), 503, {
  CONTACT_MAIL: { async send() { throw new Error("private detail"); } },
}));

test("sends one plain-text message with fixed sender, visitor Reply-To and trimmed fields", async () => {
  const sent = await check(submission({
    name: " A ", email: " ada+test@example.org ", message: "  Hi, 世界!\nLine two\r\nBcc: body only  ",
    website: undefined,
  }), 200);
  assert.equal(sent.length, 1);
  const [{ from, to, raw }] = sent;
  assert.equal(from, "website@polaris-id.org");
  assert.equal(to, inbox);
  assert.doesNotMatch(raw, /(?<!\r)\n|\r(?!\n)/);
  const [head, body] = raw.split("\r\n\r\n");
  const headers = head.split("\r\n");
  assert.ok(headers.includes("From: Polaris ID website <website@polaris-id.org>"));
  assert.ok(headers.includes("To: " + inbox));
  assert.ok(headers.includes("Reply-To: " + valid.email));
  assert.ok(headers.includes("Subject: Website message from A"));
  assert.match(head, /^Message-ID: <[0-9a-f-]+@polaris-id\.org>$/m);
  assert.match(head, /^Date: .+ \+0000$/m);
  assert.ok(headers.includes("MIME-Version: 1.0"));
  assert.ok(headers.includes("Content-Type: text/plain; charset=UTF-8"));
  assert.ok(headers.includes("Content-Transfer-Encoding: base64"));
  assert.doesNotMatch(head, /Bcc:/);
  assert.ok(body.split("\r\n").every(line => line.length <= 76));
  assert.equal(Buffer.from(body, "base64").toString(),
    "Hi, 世界!\r\nLine two\r\nBcc: body only\r\n\r\nA <ada+test@example.org>\r\n");
});

test("a non-ASCII subject folds into complete RFC 2047 encoded words", async () => {
  const name = "Zoë " + "🌐".repeat(96);
  const [{ raw }] = await check(submission({ name }), 200);
  const subject = raw.match(/^Subject: (.+(?:\r\n .+)*)/m)[1];
  const decoded = subject.split("\r\n ").map(word => {
    assert.ok(word.length <= 75);
    assert.match(word, /^=\?UTF-8\?B\?[A-Za-z0-9+/=]+\?=$/);
    return Buffer.from(word.slice(10, -2), "base64").toString();
  });
  assert.equal(decoded.join(""), "Website message from " + name);
});
