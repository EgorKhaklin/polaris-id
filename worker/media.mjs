// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors

// The asset binding can omit Content-Length even though the public
// response has it. Check these lengths against the shipped files in CI
// so a two-byte probe never needs to buffer a whole film to find its size.
const lengths = new Map([
  ["/threshold.mp3", 1277805],
  ["/vigil.mp3", 2218989],
  ["/film/compact/passage-tall.mp4", 6897820],
  ["/film/compact/passage-wide.mp4", 10364011],
]);

// Workers Static Assets can return the whole file for a range request.
// Safari probes a movie with bytes=0-1 before it will start playback.
// Pass through a native 206 if the binding already serves the range.
export async function serveMedia(request, assets) {
  const file = await assets.fetch(request);
  const size = Number(file.headers.get("Content-Length")) || lengths.get(new URL(request.url).pathname);
  if (file.status !== 200 || !["GET", "HEAD"].includes(request.method) ||
      !Number.isSafeInteger(size) || size <= 0 || file.headers.has("Content-Encoding") ||
      !/^(video\/mp4|audio\/mpeg)(;|$)/i.test(file.headers.get("Content-Type"))) return file;

  const headers = new Headers(file.headers);
  headers.set("Accept-Ranges", "bytes");
  const range = /^bytes=(\d*)-(\d*)$/i.exec(request.headers.get("Range") || "");
  const validator = request.headers.get("If-Range");
  // Unrecognized and multipart requests may be answered with a full 200.
  // Never combine a cached part of an old edit with a new one.
  if (!file.body || request.method !== "GET" || !range || !(range[1] || range[2]) ||
      (validator !== null && (!validator.startsWith('"') || validator !== headers.get("ETag")))) {
    return new Response(file.body, { headers });
  }
  const start = range[1] ? Number(range[1]) : Math.max(0, size - Number(range[2]));
  const end = range[1] && range[2] ? Math.min(size - 1, Number(range[2])) : size - 1;
  if (start >= size || end < start) {
    await file.body.cancel();
    headers.set("Content-Range", `bytes */${size}`);
    headers.set("Content-Length", "0");
    return new Response(null, { status: 416, headers });
  }
  const length = end - start + 1;
  headers.set("Content-Range", `bytes ${start}-${end}/${size}`);
  headers.set("Content-Length", String(length));
  if (length === size) return new Response(file.body, { status: 206, headers });

  // The Workers runtime takes Content-Length from the stream. The second
  // path lets the same handler run on a standard Web Streams implementation.
  const stream = globalThis.FixedLengthStream ? new FixedLengthStream(length) : new TransformStream();
  copyBytes(file.body, stream.writable.getWriter(), start, length);
  return new Response(stream.readable, { status: 206, headers });
}

// Respect backpressure, keep at most the current chunk, and release the
// asset stream as soon as the last requested byte has been forwarded.
async function copyBytes(source, writer, skip, remaining) {
  try {
    for await (const chunk of source) {
      if (skip >= chunk.length) {
        skip -= chunk.length;
        continue;
      }
      const count = Math.min(remaining, chunk.length - skip);
      await writer.write(chunk.subarray(skip, skip + count));
      skip = 0;
      remaining -= count;
      if (!remaining) break;
    }
    if (remaining) throw new Error("Incomplete media response");
    await writer.close();
  } catch (error) {
    await writer.abort(error).catch(() => {});
  }
}
