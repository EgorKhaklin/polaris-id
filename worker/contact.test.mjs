// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors

import assert from "node:assert/strict";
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
