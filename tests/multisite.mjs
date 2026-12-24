// Same namespace as the test server, with ALLOW_LOOPBACK_IPS=1 and local
// /etc/hosts entries for site0.test ... site63.test pointing at 127.0.0.1.
// Four independent browser sessions, 64 simultaneous destinations per page.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { performance } from "node:perf_hooks";

const port = process.argv[2] || 8080;
const base = "http://127.0.0.1:" + port;
const sites = 64;
const tabs = 4;
const pages = 4;
const payload = Buffer.alloc(64 * 1024, 97);
const server = createServer((req, res) => {
  res.writeHead(200, {
    "Content-Length": payload.length,
    "X-Site": req.headers.host,
    "Connection": "close",
  });
  res.end(payload);
});
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));

function send(ws, type, id, body) {
  const packet = Buffer.alloc(5 + body.length);
  packet[0] = type;
  packet.writeUInt32LE(id, 1);
  body.copy(packet, 5);
  ws.send(packet);
}

async function open() {
  const res = await fetch(base + "/api/register", {
    method: "POST", headers: { Origin: base },
    body: new URLSearchParams({ username: "sites_" + randomUUID().slice(0, 8), password: randomUUID() }),
  });
  assert.equal(res.status, 200);
  const cookie = res.headers.get("set-cookie").split(";")[0];
  const ws = new WebSocket("ws://127.0.0.1:" + port + "/wisp/", {
    headers: { Cookie: cookie, Origin: base },
  });
  ws.binaryType = "arraybuffer";
  await new Promise((resolve, reject) => {
    ws.onerror = () => reject(new Error("WebSocket handshake failed"));
    ws.onmessage = event => {
      const b = Buffer.from(event.data);
      assert.equal(b[0], 3);
      assert.equal(b.readUInt32LE(1), 0);
      resolve();
    };
  });
  return ws;
}

function navigate(ws, page) {
  const active = new Map();
  const elapsed = [];
  return new Promise((resolve, reject) => {
    ws.onclose = () => reject(new Error("WebSocket closed during navigation"));
    ws.onmessage = event => {
      const b = Buffer.from(event.data);
      const id = b.readUInt32LE(1);
      const stream = active.get(id);
      if (b[0] === 2) stream.chunks.push(b.subarray(5));
      if (b[0] !== 4) return;
      assert.equal(b[5], 2, "unexpected upstream close, check the test host mapping");
      elapsed.push(performance.now() - stream.start);
      const data = Buffer.concat(stream.chunks);
      const end = data.indexOf("\r\n\r\n");
      assert.ok(end > 0);
      assert.ok(data.toString("latin1", 0, end).includes("X-Site: " + stream.host + "\r\n"));
      assert.ok(data.subarray(end + 4).equals(payload));
      active.delete(id);
      if (!active.size) resolve(elapsed);
    };
    for (let i = 0; i < sites; i++) {
      const id = page * sites + i + 1;
      const host = `site${i}.test`;
      const connect = Buffer.alloc(3 + host.length);
      connect[0] = 1;
      connect.writeUInt16LE(server.address().port, 1);
      connect.write(host, 3);
      active.set(id, { host, start: performance.now(), chunks: [] });
      send(ws, 1, id, connect);
      send(ws, 2, id, Buffer.from(`GET / HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`));
    }
  });
}

const timeout = setTimeout(() => { throw new Error("test timeout"); }, 30000);
const sockets = await Promise.all(Array.from({ length: tabs }, open));
try {
  for (let page = 0; page < pages; page++) {
    const times = (await Promise.all(sockets.map(ws => navigate(ws, page)))).flat().sort((a, b) => a - b);
    const percentile = p => times[Math.ceil(times.length * p) - 1].toFixed(1);
    console.log(`PASS page ${page + 1} (${tabs} x ${sites}): p50 ${percentile(.5)} ms, p95 ${percentile(.95)} ms`);
  }
} finally {
  clearTimeout(timeout);
  sockets.forEach(ws => ws.close());
  server.close();
}
