// Local HTTP contract checks. Use a disposable database.
import { get } from "node:http";
import { gunzipSync } from "node:zlib";
import { randomUUID } from "node:crypto";
import assert from "node:assert/strict";

const port = process.argv[2] || 8080;
const base = "http://127.0.0.1:" + port;
function read(path, encoding, { method = "GET", ...headers } = {}) {
  return new Promise((resolve, reject) => {
    get(base + path, { method, headers: { "Accept-Encoding": encoding, ...headers } }, res => {
      const chunks = [];
      res.on("data", data => chunks.push(data));
      res.on("end", () => resolve({
        status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks),
      }));
      res.on("error", reject);
    }).on("error", reject);
  });
}

for (const path of ["/", "/index.css", "/libcurl/index.mjs", "/scram/scramjet.wasm.wasm"]) {
  const raw = await read(path, "identity");
  assert.equal(raw.status, 200);
  const gzip = await read(path, "br, GZip;q=0.8");
  assert.equal(gzip.headers["content-encoding"], "gzip");
  assert.deepEqual(gunzipSync(gzip.body), raw.body);
  assert.equal(raw.headers.etag, gzip.headers.etag);
  assert.equal(gzip.headers.vary, "Accept-Encoding");
  const plain = await read(path, "gzip;q=0.000, *;q=1");
  assert.equal(plain.headers["content-encoding"], undefined);
  assert.deepEqual(plain.body, raw.body);
  const head = await read(path, "gzip", { method: "HEAD" });
  assert.equal(head.status, 200);
  assert.equal(head.body.length, 0);
  assert.equal(Number(head.headers["content-length"]), gzip.body.length);
  const cached = await read(path, "gzip", { "If-None-Match": '"older", ' + gzip.headers.etag });
  assert.equal(cached.status, 304);
  assert.equal(cached.body.length, 0);
  console.log("PASS gzip, identity, HEAD and cache revalidation", path);
}

const fields = { username: "api_" + randomUUID().slice(0, 8), password: randomUUID() };
const post = (path, body, headers = {}) => fetch(base + path, {
  method: "POST", headers: { Origin: base, ...headers }, body: new URLSearchParams(body),
});
const created = await post("/api/register", fields);
assert.equal(created.status, 200);
const headers = { Cookie: created.headers.get("set-cookie").split(";")[0] };
const ws = new WebSocket(base.replace(/^http/, "ws") + "/wisp/", { headers: { ...headers, Origin: base } });
await new Promise((resolve, reject) => {
  ws.onmessage = resolve;
  ws.onerror = () => reject(new Error("Could not start browser session"));
});
const disconnected = new Promise(resolve => { ws.onclose = resolve; });
await Promise.all(Array.from({ length: 32 }, async () => {
  const me = await fetch((process.env.CHECK_BASE || base) + "/api/me", { headers });
  assert.equal(me.status, 200);
  assert.deepEqual(await me.json(), { username: fields.username });
}));
const logout = await post("/api/logout", {}, headers);
assert.equal(logout.status, 200);
assert.match(logout.headers.get("set-cookie"), /Max-Age=0/);
const deadline = setTimeout(() => { throw new Error("WebSocket stayed open after logout"); }, 3000);
await disconnected;
clearTimeout(deadline);
const login = await post("/api/login", fields);
assert.equal(login.status, 200);
console.log("PASS registration, 32 concurrent session checks, logout and login");
