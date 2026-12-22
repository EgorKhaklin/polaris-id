// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors

import { allowedOrigin, buildMime, FROM, parseContact } from "./contact.mjs";
import { serveMedia } from "./media.mjs";

const MAX_BYTES = 16 * 1024;
const headers = {
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
};

function reply(status) {
  return new Response(JSON.stringify({ ok: status === 200 }), {
    status,
    headers: status === 405 ? { ...headers, Allow: "POST" } : headers,
  });
}

async function readContact(request) {
  if (Number(request.headers.get("Content-Length")) > MAX_BYTES) return reply(413);
  if (!request.body) return reply(400);

  // The length can be missing or inaccurate. Bound the stream before decoding JSON.
  const bytes = new Uint8Array(MAX_BYTES);
  let used = 0;
  try {
    for await (const chunk of request.body) {
      if (used + chunk.byteLength > MAX_BYTES) return reply(413);
      bytes.set(chunk, used);
      used += chunk.byteLength;
    }
  } catch {
    return reply(400);
  }

  const contact = parseContact(bytes.subarray(0, used));
  if (!contact) return reply(400);
  if (contact.honeypot) return reply(200);
  return contact;
}

export async function handleRequest(request, env, EmailMessage) {
  const path = new URL(request.url).pathname;
  if (path.startsWith("/film/") || path === "/vigil.mp3" || path === "/threshold.mp3") {
    return serveMedia(request, env.ASSETS);
  }
  if (!path.startsWith("/api/")) return env.ASSETS.fetch(request);
  if (path !== "/api/contact") return reply(404);
  if (request.method !== "POST") return reply(405);
  if (!allowedOrigin(request.headers.get("Origin"))) return reply(403);
  const type = request.headers.get("Content-Type");
  if (type?.split(";", 1)[0].trim().toLowerCase() !== "application/json") return reply(415);

  try {
    if (env.CONTACT_LIMIT) {
      const key = request.headers.get("CF-Connecting-IP") || "unknown";
      const result = await env.CONTACT_LIMIT.limit({ key });
      if (!result.success) return reply(429);
    }

    const contact = await readContact(request);
    if (contact instanceof Response) return contact;

    const to = env.CONTACT_TO?.trim();
    if (!to || !env.CONTACT_MAIL) return reply(503);
    const raw = buildMime(contact, to, crypto.randomUUID(), new Date());
    await env.CONTACT_MAIL.send(new EmailMessage(FROM, to, raw));
    return reply(200);
  } catch {
    return reply(503);
  }
}
