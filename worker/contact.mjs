// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors

// The original site address still serves links published before the domain change.
const WORKERS_ORIGIN = "https://polaris-id.e-khaklin.workers.dev";
export const FROM = "website@polaris-id.org";

export function allowedOrigin(origin) {
  return origin === "https://polaris-id.org" ||
    origin === "https://www.polaris-id.org" ||
    origin === WORKERS_ORIGIN;
}

// Check before trimming so a leading or trailing line break is also refused.
const headerControl = /[\p{Cc}\u2028\u2029]/u;
// One bare mailbox in Reply-To. Exclude display names, comments and address lists.
const mailbox = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;

export function parseContact(bytes) {
  let data;
  try {
    data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  if (data.website !== undefined && data.website !== "") return { honeypot: true };

  if (typeof data.name !== "string" || typeof data.email !== "string" ||
      typeof data.message !== "string") return null;
  if (headerControl.test(data.name) || headerControl.test(data.email)) return null;

  const name = data.name.trim();
  const email = data.email.trim();
  const message = data.message.trim();
  if (!name || [...name].length > 100) return null;
  if (email.length > 254 || !mailbox.test(email)) return null;
  if (!message || [...message].length > 5000) return null;
  return { name, email, message };
}

const utf8 = new TextEncoder();

function base64(text) {
  return btoa(String.fromCharCode(...utf8.encode(text)));
}

function subject(name) {
  const text = `Website message from ${name}`;
  if (/^[ -~]+$/.test(text) && !text.includes("=?")) return text;

  // 39 UTF-8 bytes leave room for the RFC 2047 wrapper and "Subject: " on
  // a 76-character line. Split only between complete Unicode characters.
  const words = [];
  let chunk = "";
  let size = 0;
  for (const char of text) {
    const length = utf8.encode(char).length;
    if (size + length > 39) {
      words.push(`=?UTF-8?B?${base64(chunk)}?=`);
      chunk = "";
      size = 0;
    }
    chunk += char;
    size += length;
  }
  words.push(`=?UTF-8?B?${base64(chunk)}?=`);
  return words.join("\r\n ");
}

export function buildMime({ name, email, message }, to, id, date) {
  const body = message.replace(/\r\n?|\n/g, "\r\n") + `\r\n\r\n${name} <${email}>\r\n`;
  return [
    `From: Polaris ID website <${FROM}>`,
    `To: ${to}`,
    `Reply-To: ${email}`,
    `Subject: ${subject(name)}`,
    `Message-ID: <${id}@polaris-id.org>`,
    `Date: ${date.toUTCString().replace("GMT", "+0000")}`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: base64",
    "",
    base64(body).match(/.{1,76}/g).join("\r\n"),
    "",
  ].join("\r\n");
}
