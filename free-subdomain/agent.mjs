const serverUrl = (process.env.FREESUB_SERVER_URL || "").replace(/\/+$/, "");
const subdomain = process.env.FREESUB_SUBDOMAIN || "";
const token = process.env.FREESUB_TOKEN || "";
const port = Number(process.env.FREESUB_PORT || 3000);
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const CONCURRENCY = 4;
const excludedHeaders = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
  "trailer", "transfer-encoding", "upgrade", "content-length", "host",
]);

if (!serverUrl || !/^https?:\/\//.test(serverUrl)) {
  throw new Error("Atur FREESUB_SERVER_URL ke URL layanan FreeSub.");
}
if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(subdomain)) {
  throw new Error("Atur FREESUB_SUBDOMAIN ke nama subdomain yang terdaftar.");
}
if (!/^fs_live_[A-Za-z0-9_-]{43}$/.test(token)) {
  throw new Error("FREESUB_TOKEN harus memakai format fs_live_<43 karakter Base64URL>.");
}
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error("FREESUB_PORT harus berupa port lokal antara 1 dan 65535.");
}

const authorization = `Bearer ${token}`;
let stopping = false;
let backoff = 1000;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function filteredHeaders(headers, isResponse) {
  const result = {};
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (excludedHeaders.has(lower) || lower.startsWith("x-forwarded-")) continue;
    if (isResponse && lower === "content-encoding") continue;
    result[lower] = value;
  }
  if (isResponse && typeof headers.getSetCookie === "function") {
    const cookies = headers.getSetCookie();
    if (cookies.length) result["set-cookie"] = cookies;
  }
  return result;
}

async function readBounded(response) {
  const reader = response.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new Error("Respons aplikasi lokal melebihi batas 8 MiB.");
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, size);
}

async function forward(job) {
  let statusCode = 502;
  let headers = { "content-type": "text/plain; charset=utf-8" };
  let body = Buffer.from("Layanan lokal tidak dapat dijangkau.");
  try {
    const destination = new URL(job.path, `http://127.0.0.1:${port}`);
    const requestHeaders = filteredHeaders(new Headers(job.headers || {}), false);
    requestHeaders["x-forwarded-host"] = job.headers?.host || `${subdomain}.icodecloud.biz.id`;
    requestHeaders["x-forwarded-proto"] = serverUrl.startsWith("https:") ? "https" : "http";
    const localResponse = await fetch(destination, {
      method: job.method,
      headers: requestHeaders,
      body: ["GET", "HEAD"].includes(job.method) ? undefined : Buffer.from(job.bodyBase64 || "", "base64"),
      redirect: "manual",
      signal: AbortSignal.timeout(35_000),
    });
    statusCode = localResponse.status;
    headers = filteredHeaders(localResponse.headers, true);
    body = await readBounded(localResponse);
  } catch (error) {
    const responseTooLarge = error.message.includes("8 MiB");
    body = Buffer.from(responseTooLarge
      ? "Respons aplikasi lokal terlalu besar."
      : "Layanan lokal sedang offline atau tidak merespons.");
    headers = responseTooLarge
      ? { "content-type": "text/plain; charset=utf-8" }
      : { "x-freesub-offline": "1" };
    statusCode = 502;
  }

  const result = await fetch(`${serverUrl}/api/tunnel/respond`, {
    method: "POST",
    headers: { authorization, "content-type": "application/json" },
    body: JSON.stringify({
      subdomain,
      id: job.id,
      statusCode,
      headers,
      bodyBase64: body.toString("base64"),
    }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!result.ok) {
    const message = await result.text();
    throw new Error(`Server menolak respons tunnel (${result.status}): ${message}`);
  }
}

async function worker() {
  const pollUrl = new URL("/api/tunnel/poll", serverUrl);
  pollUrl.searchParams.set("subdomain", subdomain);
  while (!stopping) {
    try {
      const response = await fetch(pollUrl, {
        headers: { authorization },
        signal: AbortSignal.timeout(30_000),
      });
      if (response.status === 401 || response.status === 404) {
        console.error(`Pendaftaran tidak valid (${response.status}); periksa subdomain dan token.`);
        process.exitCode = 1;
        stopping = true;
        return;
      }
      if (!response.ok) throw new Error(`Polling gagal dengan status ${response.status}.`);
      const payload = await response.json();
      backoff = 1000;
      if (payload.job) await forward(payload.job);
    } catch (error) {
      if (stopping) return;
      console.error(error.message);
      await sleep(backoff);
      backoff = Math.min(backoff * 2, 30_000);
    }
  }
}

process.on("SIGINT", () => { stopping = true; });
process.on("SIGTERM", () => { stopping = true; });
console.log(`Tunnel ${subdomain} tersambung ke ${serverUrl}; meneruskan ke port lokal ${port}.`);
await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()));
