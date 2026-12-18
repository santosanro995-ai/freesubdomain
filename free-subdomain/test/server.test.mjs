import test from "node:test";
import assert from "node:assert/strict";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { createServiceServer } from "../server.mjs";

async function reservePort() {
  const server = createHttpServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

function cookiesFrom(response) {
  return typeof response.headers.getSetCookie === "function"
    ? response.headers.getSetCookie()
    : [response.headers.get("set-cookie") || ""];
}

async function loginWith(serviceUrl, provider) {
  const start = await fetch(`${serviceUrl}/auth/${provider}`, { redirect: "manual" });
  assert.equal(start.status, 302);
  const authorizationUrl = new URL(start.headers.get("location"));
  const state = authorizationUrl.searchParams.get("state");
  assert.ok(state);
  const stateCookie = cookiesFrom(start).find((cookie) => cookie.startsWith(`freesub_oauth_${provider}=`));
  assert.ok(stateCookie);

  const callback = await fetch(
    `${serviceUrl}/auth/${provider}/callback?code=test-code&state=${encodeURIComponent(state)}`,
    { headers: { cookie: stateCookie.split(";")[0] }, redirect: "manual" },
  );
  assert.equal(callback.status, 302);
  assert.match(callback.headers.get("location"), /auth=success/);
  const sessionCookie = cookiesFrom(callback).find((cookie) => cookie.startsWith("freesub_session="));
  assert.ok(sessionCookie);
  return sessionCookie.split(";")[0];
}

function requestWithHost(port, host, path) {
  return new Promise((resolve, reject) => {
    const request = httpRequest({ hostname: "127.0.0.1", port, path, headers: { host } }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => resolve({
        status: response.statusCode,
        text: () => Buffer.concat(chunks).toString("utf8"),
      }));
    });
    request.setTimeout(5000, () => request.destroy(new Error(`Timed out requesting ${path}.`)));
    request.on("error", reject);
    request.end();
  });
}

test("registers a subdomain, serves offline fallback, and forwards a live request", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "freesub-test-"));
  const dataFile = join(directory, "subdomains.json");
  const usersFile = join(directory, "users.json");
  const oauthMock = createHttpServer((req, res) => {
    req.resume();
    res.setHeader("content-type", "application/json");
    if (req.url.endsWith("/token")) res.end(JSON.stringify({ access_token: "mock-access-token" }));
    else if (req.url === "/google/profile") {
      res.end(JSON.stringify({
        sub: "google-user-1",
        name: "Rani Google",
        email: "rani@example.test",
        email_verified: true,
        picture: "https://avatars.example.test/google.png",
      }));
    } else if (req.url === "/github/profile") {
      res.end(JSON.stringify({
        id: 2026,
        name: "Rani GitHub",
        login: "rani-dev",
        avatar_url: "https://avatars.example.test/github.png",
      }));
    } else if (req.url === "/github/emails") {
      res.end(JSON.stringify([{ email: "rani-github@example.test", primary: true, verified: true }]));
    } else {
      res.writeHead(404);
      res.end(JSON.stringify({ error: "not_found" }));
    }
  });
  await new Promise((resolve) => oauthMock.listen(0, "127.0.0.1", resolve));
  const oauthMockUrl = `http://127.0.0.1:${oauthMock.address().port}`;
  const servicePort = await reservePort();
  const serviceUrl = `http://127.0.0.1:${servicePort}`;
  const app = createHttpServer((req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(`local:${req.method}:${req.url}`);
  });
  const service = await createServiceServer({
    baseDomain: "icodecloud.biz.id",
    publicHost: "freesubdomain.icodedevs.biz.id",
    dataFile,
    usersFile,
    authBaseUrl: serviceUrl,
    oauthProviders: {
      google: {
        clientId: "google-test-id",
        clientSecret: "google-test-secret",
        authorizationUrl: `${oauthMockUrl}/google/authorize`,
        tokenUrl: `${oauthMockUrl}/google/token`,
        profileUrl: `${oauthMockUrl}/google/profile`,
      },
      github: {
        clientId: "github-test-id",
        clientSecret: "github-test-secret",
        authorizationUrl: `${oauthMockUrl}/github/authorize`,
        tokenUrl: `${oauthMockUrl}/github/token`,
        profileUrl: `${oauthMockUrl}/github/profile`,
        emailsUrl: `${oauthMockUrl}/github/emails`,
      },
    },
  });
  let agent;

  await new Promise((resolve) => app.listen(0, "127.0.0.1", resolve));
  await new Promise((resolve) => service.listen(servicePort, "127.0.0.1", resolve));
  t.after(async () => {
    if (agent) {
      agent.kill("SIGKILL");
      await new Promise((resolve) => agent.once("exit", resolve));
    }
    service.closeAllConnections();
    app.closeAllConnections();
    await new Promise((resolve) => app.close(resolve));
    await new Promise((resolve) => service.close(resolve));
    oauthMock.closeAllConnections();
    await new Promise((resolve) => oauthMock.close(resolve));
    await rm(directory, { recursive: true, force: true });
  });

  const portal = await requestWithHost(service.address().port, "freesubdomain.icodedevs.biz.id", "/");
  assert.equal(portal.status, 200);
  assert.match(portal.text(), /FreeSub/);
  const unknownHost = await requestWithHost(service.address().port, "unrelated.example", "/");
  assert.equal(unknownHost.status, 404);

  const providersResponse = await fetch(`${serviceUrl}/api/auth/providers`);
  assert.deepEqual(await providersResponse.json(), { google: true, github: true });
  const anonymousProfile = await fetch(`${serviceUrl}/api/auth/me`);
  assert.deepEqual(await anonymousProfile.json(), { user: null });
  const anonymousRegistration = await fetch(`${serviceUrl}/api/subdomains`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  assert.equal(anonymousRegistration.status, 401);

  const googleSession = await loginWith(serviceUrl, "google");
  const googleProfile = await fetch(`${serviceUrl}/api/auth/me`, {
    headers: { cookie: googleSession },
  });
  assert.equal((await googleProfile.json()).user.name, "Rani Google");
  const sessionCookie = await loginWith(serviceUrl, "github");
  const githubProfile = await fetch(`${serviceUrl}/api/auth/me`, {
    headers: { cookie: sessionCookie },
  });
  const githubUser = (await githubProfile.json()).user;
  assert.equal(githubUser.provider, "github");
  assert.equal(githubUser.name, "Rani GitHub");
  assert.equal(githubUser.email, "rani-github@example.test");
  assert.equal(githubUser.avatar, "https://avatars.example.test/github.png");

  const registration = await fetch(`${serviceUrl}/api/subdomains`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: sessionCookie },
    body: "{}",
  });
  assert.equal(registration.status, 201);
  const created = await registration.json();
  assert.match(created.domain, /^app-[a-z2-9]+\.icodecloud\.biz\.id$/);
  assert.match(created.token, /^fs_live_[A-Za-z0-9_-]{43}$/);

  const offline = await requestWithHost(servicePort, created.domain, "/check");
  assert.equal(offline.status, 503);
  assert.match(offline.text(), /Website sedang offline/);

  const unauthorized = await fetch(`${serviceUrl}/api/tunnel/poll?subdomain=${created.subdomain}`, {
    headers: { authorization: "Bearer wrong-token" },
  });
  assert.equal(unauthorized.status, 401);

  agent = spawn(process.execPath, [join(process.cwd(), "agent.mjs")], {
    env: {
      ...process.env,
      FREESUB_SERVER_URL: serviceUrl,
      FREESUB_SUBDOMAIN: created.subdomain,
      FREESUB_TOKEN: created.token,
      FREESUB_PORT: String(app.address().port),
    },
    stdio: "ignore",
  });

  const deadline = Date.now() + 8_000;
  let live;
  while (Date.now() < deadline) {
    live = await requestWithHost(servicePort, created.domain, "/hello?from=test");
    if (live.status !== 503) break;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.equal(live.status, 200);
  assert.equal(live.text(), "local:GET:/hello?from=test");
  const appApi = await requestWithHost(servicePort, created.domain, "/api/subdomains");
  assert.equal(appApi.status, 200);
  assert.equal(appApi.text(), "local:GET:/api/subdomains");

  await new Promise((resolve) => app.close(resolve));
  const appOffline = await requestWithHost(servicePort, created.domain, "/after-app-stop");
  assert.equal(appOffline.status, 503);
  assert.match(appOffline.text(), /Website sedang offline/);

  const deleted = await fetch(`${serviceUrl}/api/subdomains/${created.subdomain}`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${created.token}` },
  });
  assert.equal(deleted.status, 200);
  const revoked = await requestWithHost(servicePort, created.domain, "/");
  assert.equal(revoked.status, 404);

  const logout = await fetch(`${serviceUrl}/api/auth/logout`, {
    method: "POST",
    headers: { cookie: sessionCookie },
  });
  assert.equal(logout.status, 200);
  const loggedOut = await fetch(`${serviceUrl}/api/auth/me`, {
    headers: { cookie: sessionCookie },
  });
  assert.deepEqual(await loggedOut.json(), { user: null });
});
