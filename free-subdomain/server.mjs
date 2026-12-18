import { createServer } from "node:http";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = dirname(fileURLToPath(import.meta.url));
const MAX_REQUEST_BYTES = 1024 * 1024;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const MAX_RESPONSE_JSON_BYTES = Math.ceil(MAX_RESPONSE_BYTES * 4 / 3) + 32 * 1024;
const REQUEST_TIMEOUT_MS = 45_000;
const POLL_TIMEOUT_MS = 20_000;
const MAX_AGENT_POLLERS = 4;
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const AGENT_TOKEN_PREFIX = "fs_live_";
const LABEL_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789";
const RESERVED = new Set(["www", "api", "mail", "ftp", "admin", "freesubdomain", "localhost"]);
const HOP_HEADERS = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
  "trailer", "transfer-encoding", "upgrade", "content-length",
]);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function hashToken(token) {
  return createHash("sha256").update(token).digest();
}

function parseCookies(header = "") {
  const cookies = {};
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator <= 0) continue;
    cookies[part.slice(0, separator).trim()] = part.slice(separator + 1).trim();
  }
  return cookies;
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    avatar: user.avatar,
    provider: user.provider,
  };
}

function constantTimeEqual(left, right) {
  const leftHash = hashToken(left);
  const rightHash = Buffer.from(right, "hex");
  if (leftHash.length !== rightHash.length) return false;
  return timingSafeEqual(leftHash, rightHash);
}

function json(res, status, value) {
  const body = Buffer.from(JSON.stringify(value));
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": body.length,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(body);
}

function sendHtml(res, status, html, method) {
  const body = Buffer.from(html);
  res.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "content-length": body.length,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
  });
  res.end(method === "HEAD" ? undefined : body);
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]);
}

function getSlug(host, baseDomain) {
  const suffix = `.${baseDomain}`;
  if (!host.endsWith(suffix)) return null;
  const slug = host.slice(0, -suffix.length);
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(slug) && !slug.includes(".")
    ? slug
    : null;
}

function readBody(req, maxBytes) {
  return new Promise((resolveBody, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      if (!tooLarge) chunks.push(chunk);
    });
    req.on("end", () => {
      if (tooLarge) reject(new HttpError(413, "Request body terlalu besar."));
      else resolveBody(Buffer.concat(chunks));
    });
    req.on("error", reject);
  });
}

async function readJson(req, maxBytes = 16 * 1024) {
  const body = await readBody(req, maxBytes);
  if (!body.length) return {};
  try {
    return JSON.parse(body.toString("utf8"));
  } catch {
    throw new HttpError(400, "JSON tidak valid.");
  }
}

function safeResponseHeaders(headers) {
  const result = {};
  for (const [name, value] of Object.entries(headers || {})) {
    const lower = name.toLowerCase();
    if (HOP_HEADERS.has(lower) || !/^[a-z0-9-]+$/.test(lower)) continue;
    const values = Array.isArray(value) ? value : [value];
    if (values.every((item) => typeof item === "string" && !/[\r\n]/.test(item))) {
      result[lower] = values.length === 1 ? values[0] : values;
    }
  }
  return result;
}

function randomSlug(records) {
  for (let attempt = 0; attempt < 20; attempt++) {
    let suffix = "";
    const random = randomBytes(9);
    for (const byte of random) suffix += LABEL_ALPHABET[byte % LABEL_ALPHABET.length];
    const slug = `app-${suffix}`;
    if (!records[slug] && !RESERVED.has(slug)) return slug;
  }
  throw new HttpError(503, "Nama subdomain sedang tidak tersedia. Coba lagi.");
}

export async function createServiceServer(options = {}) {
  const baseDomain = (options.baseDomain || process.env.BASE_DOMAIN || "icodecloud.biz.id").toLowerCase();
  const publicHost = (options.publicHost || process.env.PUBLIC_HOST || "freesubdomain.icodedevs.biz.id").toLowerCase();
  const dataFile = resolve(options.dataFile || process.env.DATA_FILE || join(ROOT, "data", "subdomains.json"));
  const usersFile = resolve(options.usersFile || process.env.USERS_FILE || join(ROOT, "data", "users.json"));
  const authBaseUrl = (options.authBaseUrl || process.env.AUTH_BASE_URL || `https://${publicHost}`).replace(/\/+$/, "");
  const authBase = new URL(authBaseUrl);
  if (!["http:", "https:"].includes(authBase.protocol)) throw new Error("AUTH_BASE_URL harus menggunakan HTTP atau HTTPS.");
  const secureCookies = authBase.protocol === "https:";
  const providerDefaults = {
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID || "",
      clientSecret: process.env.GOOGLE_CLIENT_SECRET || "",
      authorizationUrl: "https://accounts.google.com/o/oauth2/v2/auth",
      tokenUrl: "https://oauth2.googleapis.com/token",
      profileUrl: "https://openidconnect.googleapis.com/v1/userinfo",
    },
    github: {
      clientId: process.env.GITHUB_CLIENT_ID || "",
      clientSecret: process.env.GITHUB_CLIENT_SECRET || "",
      authorizationUrl: "https://github.com/login/oauth/authorize",
      tokenUrl: "https://github.com/login/oauth/access_token",
      profileUrl: "https://api.github.com/user",
      emailsUrl: "https://api.github.com/user/emails",
    },
  };
  const oauthProviders = Object.fromEntries(Object.entries(providerDefaults).map(([name, defaults]) => [
    name,
    { ...defaults, ...(options.oauthProviders?.[name] || {}) },
  ]));
  const records = {};
  const users = new Map();
  const identityUsers = new Map();
  const sessions = new Map();
  const oauthStates = new Map();
  const waitingAgents = new Map();
  const pendingRequests = new Map();
  const registrationsByUser = new Map();
  const dataDir = dirname(dataFile);
  await mkdir(dataDir, { recursive: true });

  try {
    const loaded = JSON.parse(await readFile(dataFile, "utf8"));
    if (!loaded || typeof loaded !== "object" || Array.isArray(loaded)) {
      throw new Error("Data subdomain harus berupa object JSON.");
    }
    for (const [slug, entry] of Object.entries(loaded)) {
      if (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(slug)
        && entry && typeof entry.tokenHash === "string" && /^[a-f0-9]{64}$/.test(entry.tokenHash)) {
        records[slug] = entry;
      }
    }
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  try {
    const loadedUsers = JSON.parse(await readFile(usersFile, "utf8"));
    if (!Array.isArray(loadedUsers)) throw new Error("Data pengguna harus berupa array JSON.");
    for (const user of loadedUsers) {
      if (user && typeof user.id === "string" && typeof user.provider === "string"
        && typeof user.providerId === "string" && typeof user.name === "string") {
        users.set(user.id, user);
        identityUsers.set(`${user.provider}:${user.providerId}`, user.id);
      }
    }
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  let writeQueue = Promise.resolve();
  function persistRecords() {
    writeQueue = writeQueue.then(async () => {
      const temporaryFile = `${dataFile}.${process.pid}.tmp`;
      await writeFile(temporaryFile, JSON.stringify(records, null, 2), { mode: 0o600 });
      await rename(temporaryFile, dataFile);
    });
    return writeQueue;
  }

  let userWriteQueue = Promise.resolve();
  function persistUsers() {
    userWriteQueue = userWriteQueue.then(async () => {
      const temporaryFile = `${usersFile}.${process.pid}.tmp`;
      await writeFile(temporaryFile, JSON.stringify([...users.values()], null, 2), { mode: 0o600 });
      await rename(temporaryFile, usersFile);
    });
    return userWriteQueue;
  }

  function serializeCookie(name, value, maxAge, callbackPath = "/") {
    const flags = [`${name}=${value}`, `Path=${callbackPath}`, "HttpOnly", "SameSite=Lax", `Max-Age=${maxAge}`];
    if (secureCookies) flags.push("Secure");
    return flags.join("; ");
  }

  function currentUser(req) {
    const token = parseCookies(req.headers.cookie).freesub_session;
    if (!token) return null;
    const key = hashToken(token).toString("hex");
    const session = sessions.get(key);
    if (!session) return null;
    if (session.expiresAt <= Date.now()) {
      sessions.delete(key);
      return null;
    }
    return users.get(session.userId) || null;
  }

  function createSession(user, res) {
    const token = randomBytes(32).toString("base64url");
    sessions.set(hashToken(token).toString("hex"), {
      userId: user.id,
      expiresAt: Date.now() + SESSION_TTL_SECONDS * 1000,
    });
    res.setHeader("set-cookie", serializeCookie("freesub_session", token, SESSION_TTL_SECONDS));
  }

  function authRedirect(res, provider, status) {
    res.writeHead(302, {
      location: `${authBaseUrl}/?auth=${status}`,
      "set-cookie": serializeCookie(`freesub_oauth_${provider}`, "", 0, `/auth/${provider}/callback`),
      "cache-control": "no-store",
    });
    res.end();
  }

  function requireProvider(provider) {
    const config = oauthProviders[provider];
    if (!config || !config.clientId || !config.clientSecret) {
      throw new HttpError(503, `Login ${provider} belum dikonfigurasi di server.`);
    }
    return config;
  }

  async function fetchJson(url, options, provider) {
    const response = await fetch(url, { ...options, signal: AbortSignal.timeout(12_000) });
    if (!response.ok) throw new HttpError(502, `Provider ${provider} merespons dengan status ${response.status}.`);
    return response.json();
  }

  async function loadProviderProfile(provider, config, code, redirectUri) {
    let tokenData;
    if (provider === "google") {
      tokenData = await fetchJson(config.tokenUrl, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code,
          client_id: config.clientId,
          client_secret: config.clientSecret,
          redirect_uri: redirectUri,
          grant_type: "authorization_code",
        }),
      }, provider);
      if (typeof tokenData.access_token !== "string") throw new HttpError(502, "Provider Google tidak mengembalikan access token.");
      const profile = await fetchJson(config.profileUrl, {
        headers: { authorization: `Bearer ${tokenData.access_token}` },
      }, provider);
      if (typeof profile.sub !== "string" || typeof profile.email !== "string" || profile.email_verified !== true) {
        throw new HttpError(403, "Akun Google harus memiliki email terverifikasi.");
      }
      return {
        providerId: profile.sub,
        name: typeof profile.name === "string" && profile.name.trim() ? profile.name.trim() : profile.email,
        email: profile.email,
        avatar: typeof profile.picture === "string" ? profile.picture : "",
      };
    }

    tokenData = await fetchJson(config.tokenUrl, {
      method: "POST",
      headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: config.clientId,
        client_secret: config.clientSecret,
        redirect_uri: redirectUri,
      }),
    }, provider);
    if (typeof tokenData.access_token !== "string") throw new HttpError(502, "Provider GitHub tidak mengembalikan access token.");
    const headers = {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${tokenData.access_token}`,
      "user-agent": "FreeSub",
      "x-github-api-version": "2022-11-28",
    };
    const profile = await fetchJson(config.profileUrl, { headers }, provider);
    if (typeof profile.id !== "number" && typeof profile.id !== "string") {
      throw new HttpError(502, "Profil GitHub tidak valid.");
    }
    let email = null;
    if (config.emailsUrl) {
      const emailList = await fetchJson(config.emailsUrl, { headers }, provider);
      if (Array.isArray(emailList)) {
        const primaryEmail = emailList.find((entry) => entry && entry.primary === true && entry.verified === true);
        if (primaryEmail && typeof primaryEmail.email === "string") email = primaryEmail.email;
      }
    }
    return {
      providerId: String(profile.id),
      name: typeof profile.name === "string" && profile.name.trim()
        ? profile.name.trim()
        : typeof profile.login === "string" ? profile.login : "GitHub user",
      email,
      avatar: typeof profile.avatar_url === "string" ? profile.avatar_url : "",
    };
  }

  async function upsertUser(provider, profile) {
    const identity = `${provider}:${profile.providerId}`;
    const userId = identityUsers.get(identity);
    const previous = userId ? users.get(userId) : null;
    const user = {
      id: previous ? previous.id : randomUUID(),
      provider,
      providerId: profile.providerId,
      name: profile.name,
      email: profile.email,
      avatar: profile.avatar,
      createdAt: previous ? previous.createdAt : new Date().toISOString(),
    };
    users.set(user.id, user);
    identityUsers.set(identity, user.id);
    try {
      await persistUsers();
    } catch (error) {
      if (previous) users.set(previous.id, previous);
      else {
        users.delete(user.id);
        identityUsers.delete(identity);
      }
      throw error;
    }
    return user;
  }

  function beginOAuth(provider, res) {
    const config = requireProvider(provider);
    const state = randomBytes(32).toString("base64url");
    const now = Date.now();
    for (const [savedState, saved] of oauthStates) {
      if (saved.expiresAt <= now) oauthStates.delete(savedState);
    }
    oauthStates.set(state, { provider, expiresAt: now + OAUTH_STATE_TTL_MS });
    const redirectUri = `${authBaseUrl}/auth/${provider}/callback`;
    const authorizationUrl = new URL(config.authorizationUrl);
    authorizationUrl.searchParams.set("client_id", config.clientId);
    authorizationUrl.searchParams.set("redirect_uri", redirectUri);
    authorizationUrl.searchParams.set("response_type", "code");
    authorizationUrl.searchParams.set("state", state);
    authorizationUrl.searchParams.set("scope", provider === "google" ? "openid email profile" : "read:user user:email");
    if (provider === "google") authorizationUrl.searchParams.set("prompt", "select_account");
    res.writeHead(302, {
      location: authorizationUrl.toString(),
      "set-cookie": serializeCookie(`freesub_oauth_${provider}`, state, 600, `/auth/${provider}/callback`),
      "cache-control": "no-store",
    });
    res.end();
  }

  async function completeOAuth(provider, req, res, url) {
    const stateCookieName = `freesub_oauth_${provider}`;
    const stateCookie = parseCookies(req.headers.cookie)[stateCookieName] || "";
    const state = url.searchParams.get("state") || "";
    const savedState = oauthStates.get(state);
    try {
      if (!state || !stateCookie || stateCookie !== state || !savedState
        || savedState.provider !== provider || savedState.expiresAt <= Date.now()) {
        throw new HttpError(400, "State OAuth tidak valid atau kedaluwarsa.");
      }
      oauthStates.delete(state);
      if (url.searchParams.has("error")) throw new HttpError(400, "Login dibatalkan oleh pengguna.");
      const code = url.searchParams.get("code");
      if (!code) throw new HttpError(400, "Provider tidak mengirim authorization code.");
      const config = requireProvider(provider);
      const redirectUri = `${authBaseUrl}/auth/${provider}/callback`;
      const profile = await loadProviderProfile(provider, config, code, redirectUri);
      const user = await upsertUser(provider, profile);
      const stateCookieHeader = serializeCookie(stateCookieName, "", 0, `/auth/${provider}/callback`);
      createSession(user, res);
      const sessionCookieHeader = res.getHeader("set-cookie");
      res.writeHead(302, {
        location: `${authBaseUrl}/?auth=success`,
        "set-cookie": [stateCookieHeader, sessionCookieHeader],
        "cache-control": "no-store",
      });
      res.end();
    } catch (error) {
      oauthStates.delete(state);
      console.error(`OAuth ${provider} gagal: ${error.message}`);
      authRedirect(res, provider, "error");
    }
  }

  function authenticate(req, slug) {
    const entry = records[slug];
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!entry || !/^fs_live_[A-Za-z0-9_-]{43}$/.test(token) || !constantTimeEqual(token, entry.tokenHash)) {
      throw new HttpError(401, "Token tidak valid.");
    }
    return entry;
  }

  function removeWaiter(slug, waiter) {
    clearTimeout(waiter.timer);
    const list = waitingAgents.get(slug);
    if (!list) return;
    const index = list.indexOf(waiter);
    if (index !== -1) list.splice(index, 1);
    if (!list.length) waitingAgents.delete(slug);
  }

  function sendOffline(res, method, title, description, status) {
    const html = offlineTemplate
      .replaceAll("{{TITLE}}", escapeHtml(title))
      .replaceAll("{{DESCRIPTION}}", escapeHtml(description));
    sendHtml(res, status, html, method);
  }

  async function handleRegistration(req, res) {
    const user = currentUser(req);
    if (!user) throw new HttpError(401, "Login diperlukan sebelum membuat subdomain.");
    const now = Date.now();
    const recent = (registrationsByUser.get(user.id) || []).filter((time) => now - time < 60 * 60 * 1000);
    if (recent.length >= 3) throw new HttpError(429, "Batas pembuatan tercapai. Coba lagi dalam satu jam.");
    await readJson(req);
    const slug = randomSlug(records);
    const token = `${AGENT_TOKEN_PREFIX}${randomBytes(32).toString("base64url")}`;
    records[slug] = {
      tokenHash: hashToken(token).toString("hex"),
      ownerId: user.id,
      createdAt: new Date().toISOString(),
    };
    try {
      await persistRecords();
    } catch (error) {
      delete records[slug];
      throw error;
    }
    recent.push(now);
    registrationsByUser.set(user.id, recent);
    json(res, 201, { subdomain: slug, domain: `${slug}.${baseDomain}`, token });
  }

  async function handlePoll(req, res, url) {
    const slug = url.searchParams.get("subdomain") || "";
    authenticate(req, slug);
    if ((waitingAgents.get(slug) || []).length >= MAX_AGENT_POLLERS) {
      throw new HttpError(429, "Batas koneksi tunnel tercapai.");
    }
    const waiter = {
      deliver(job) {
        clearTimeout(waiter.timer);
        removeWaiter(slug, waiter);
        json(res, 200, { job });
      },
      timer: null,
    };
    waiter.timer = setTimeout(() => waiter.deliver(null), POLL_TIMEOUT_MS);
    if (!waitingAgents.has(slug)) waitingAgents.set(slug, []);
    waitingAgents.get(slug).push(waiter);
    res.on("close", () => removeWaiter(slug, waiter));
  }

  async function handleTunnelResponse(req, res) {
    const body = await readJson(req, MAX_RESPONSE_JSON_BYTES);
    const { subdomain, id, statusCode, headers, bodyBase64 } = body;
    if (typeof subdomain !== "string" || typeof id !== "string" || typeof bodyBase64 !== "string"
      || !Number.isInteger(statusCode) || statusCode < 200 || statusCode > 599) {
      throw new HttpError(400, "Format respons tunnel tidak valid.");
    }
    authenticate(req, subdomain);
    const pending = pendingRequests.get(id);
    if (!pending || pending.subdomain !== subdomain) throw new HttpError(404, "Permintaan tunnel sudah berakhir.");
    const responseBody = Buffer.from(bodyBase64, "base64");
    if (responseBody.length > MAX_RESPONSE_BYTES) throw new HttpError(413, "Respons lokal terlalu besar.");
    pendingRequests.delete(id);
    clearTimeout(pending.timer);
    const responseHeaders = safeResponseHeaders(headers);
    if (statusCode === 502 && responseHeaders["x-freesub-offline"] === "1") {
      sendOffline(
        pending.res,
        pending.method,
        "Website sedang offline",
        "Tunnel tersambung, tetapi aplikasi Node.js atau Python di port lokal tidak berjalan.",
        503,
      );
      json(res, 200, { delivered: true });
      return;
    }
    pending.res.writeHead(statusCode, responseHeaders);
    pending.res.end(responseBody);
    json(res, 200, { delivered: true });
  }

  async function handlePublicRequest(req, res, slug) {
    const body = await readBody(req, MAX_REQUEST_BYTES);
    if (typeof req.url !== "string" || !req.url.startsWith("/") || req.url.startsWith("//")) {
      throw new HttpError(400, "Jalur permintaan tidak valid.");
    }
    const pollers = waitingAgents.get(slug);
    if (!records[slug]) {
      sendOffline(res, req.method, "Subdomain belum tersedia", "Nama ini belum terdaftar pada layanan FreeSub.", 404);
      return;
    }
    if (!pollers || pollers.length === 0) {
      sendOffline(res, req.method, "Website sedang offline", "Tunnel belum tersambung. Pastikan agent berjalan dan aplikasi lokalmu aktif.", 503);
      return;
    }
    const waiter = pollers.shift();
    if (!pollers.length) waitingAgents.delete(slug);
    const id = randomUUID();
    const job = {
      id,
      method: req.method,
      path: req.url || "/",
      headers: req.headers,
      bodyBase64: body.toString("base64"),
    };
    const timeoutPage = offlineTemplate
      .replaceAll("{{TITLE}}", "Aplikasi tidak merespons")
      .replaceAll("{{DESCRIPTION}}", "Tunnel tersambung, tetapi layanan lokal tidak merespons tepat waktu.");
    const timer = setTimeout(() => {
      pendingRequests.delete(id);
      sendHtml(res, 504, timeoutPage, req.method);
    }, REQUEST_TIMEOUT_MS);
    pendingRequests.set(id, { subdomain: slug, res, timer, method: req.method });
    waiter.deliver(job);
  }

  const indexHtml = await readFile(join(ROOT, "index.html"), "utf8");
  const offlineTemplate = await readFile(join(ROOT, "offline.html"), "utf8");
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
      const host = (req.headers.host || "").split(":")[0].toLowerCase();
      const slug = getSlug(host, baseDomain);
      const isPortal = host === publicHost || host === "localhost" || host === "127.0.0.1";
      if (isPortal && url.pathname === "/healthz" && req.method === "GET") {
        json(res, 200, { status: "ok" });
        return;
      }
      if (isPortal && url.pathname === "/api/auth/providers" && req.method === "GET") {
        json(res, 200, {
          google: Boolean(oauthProviders.google.clientId && oauthProviders.google.clientSecret),
          github: Boolean(oauthProviders.github.clientId && oauthProviders.github.clientSecret),
        });
        return;
      }
      if (isPortal && url.pathname === "/api/auth/me" && req.method === "GET") {
        const user = currentUser(req);
        json(res, 200, { user: user ? publicUser(user) : null });
        return;
      }
      if (isPortal && url.pathname === "/api/auth/logout" && req.method === "POST") {
        const token = parseCookies(req.headers.cookie).freesub_session;
        if (token) sessions.delete(hashToken(token).toString("hex"));
        res.setHeader("set-cookie", serializeCookie("freesub_session", "", 0));
        json(res, 200, { loggedOut: true });
        return;
      }
      const authRoute = url.pathname.match(/^\/auth\/(google|github)(\/callback)?$/);
      if (isPortal && authRoute && req.method === "GET") {
        const provider = authRoute[1];
        if (authRoute[2]) await completeOAuth(provider, req, res, url);
        else beginOAuth(provider, res);
        return;
      }
      if (isPortal && req.method === "POST" && url.pathname === "/api/subdomains") {
        await handleRegistration(req, res);
        return;
      }
      if (isPortal && req.method === "GET" && url.pathname === "/api/tunnel/poll") {
        await handlePoll(req, res, url);
        return;
      }
      if (isPortal && req.method === "POST" && url.pathname === "/api/tunnel/respond") {
        await handleTunnelResponse(req, res);
        return;
      }
      if (isPortal && req.method === "DELETE" && url.pathname.startsWith("/api/subdomains/")) {
        const slug = url.pathname.slice("/api/subdomains/".length);
        authenticate(req, slug);
        const entry = records[slug];
        delete records[slug];
        try {
          await persistRecords();
        } catch (error) {
          records[slug] = entry;
          throw error;
        }
        const pollers = waitingAgents.get(slug) || [];
        for (const waiter of [...pollers]) waiter.deliver(null);
        for (const [id, pending] of pendingRequests) {
          if (pending.subdomain !== slug) continue;
          pendingRequests.delete(id);
          clearTimeout(pending.timer);
          sendOffline(
            pending.res,
            pending.method,
            "Subdomain dinonaktifkan",
            "Pemilik telah menonaktifkan subdomain ini.",
            410,
          );
        }
        json(res, 200, { deleted: true });
        return;
      }

      if (slug) {
        await handlePublicRequest(req, res, slug);
        return;
      }
      if (!isPortal) {
        json(res, 404, { error: "Halaman tidak ditemukan." });
        return;
      }
      if (req.method === "GET" && url.pathname === "/agent.mjs") {
        const agent = await readFile(join(ROOT, "agent.mjs"));
        res.writeHead(200, {
          "content-type": "text/javascript; charset=utf-8",
          "content-length": agent.length,
          "cache-control": "public, max-age=300",
          "x-content-type-options": "nosniff",
        });
        res.end(agent);
        return;
      }
      if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
        sendHtml(res, 200, indexHtml, req.method);
        return;
      }
      if (req.method === "GET" && url.pathname === "/favicon.ico") {
        res.writeHead(204);
        res.end();
        return;
      }
      json(res, 404, { error: "Halaman tidak ditemukan." });
    } catch (error) {
      if (res.headersSent) {
        res.destroy(error);
        return;
      }
      const status = error instanceof HttpError ? error.status : 500;
      if (status >= 500) console.error("Permintaan gagal:", error.message);
      json(res, status, { error: status === 500 ? "Terjadi kesalahan pada server." : error.message });
    }
  });

  server.on("close", () => {
    for (const pending of pendingRequests.values()) clearTimeout(pending.timer);
    for (const waiters of waitingAgents.values()) {
      for (const waiter of waiters) clearTimeout(waiter.timer);
    }
  });
  return server;
}

const currentFile = process.argv[1] ? resolve(process.argv[1]) : "";
if (currentFile && import.meta.url === pathToFileURL(currentFile).href) {
  const port = Number(process.env.PORT || 8080);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("PORT tidak valid.");
  const server = await createServiceServer();
  server.listen(port, process.env.LISTEN_HOST || "127.0.0.1", () => {
    console.log(`FreeSub berjalan di port ${server.address().port}`);
  });
}
