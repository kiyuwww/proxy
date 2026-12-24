// Local read-only benchmark. Usage: SERVER_PID=1 node tests/static_perf.mjs 8080 12 120
// Run in the same PID and network namespaces as the server to also measure its CPU.
import http from "node:http";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";

const port = Number(process.argv[2] || 8080);
const clients = Number(process.argv[3] || 12);
const requests = Number(process.argv[4] || 120);
const path = process.argv[5] || "/libcurl/index.mjs";
const agent = new http.Agent({ keepAlive: true, maxSockets: clients });
const cpuTicks = () => {
  if (!process.env.SERVER_PID) return NaN;
  const stat = readFileSync(`/proc/${process.env.SERVER_PID}/stat`, "utf8").split(" ");
  return Number(stat[13]) + Number(stat[14]);
};

function get() {
  return new Promise((resolve, reject) => {
    const start = performance.now();
    const req = http.get({
      host: "127.0.0.1", port, path, agent, headers: { "Accept-Encoding": "gzip" },
    }, (res) => {
      if (res.statusCode !== 200 || res.headers["content-encoding"] !== "gzip") {
        res.resume();
        return reject(new Error(`Expected gzip asset, got ${res.statusCode}`));
      }
      let size = 0;
      res.on("data", chunk => { size += chunk.length; });
      res.on("error", reject);
      res.on("end", () => {
        if (size !== Number(res.headers["content-length"])) return reject(new Error("short response"));
        resolve(performance.now() - start);
      });
    });
    req.on("error", reject);
    req.setTimeout(15000, () => req.destroy(new Error("request timeout")));
  });
}

try {
  await Promise.all(Array.from({ length: clients }, get));
  const times = [];
  const cpu = cpuTicks();
  const start = performance.now();
  let next = 0;
  await Promise.all(Array.from({ length: clients }, async () => {
    while (next++ < requests) times.push(await get());
  }));
  const seconds = (performance.now() - start) / 1000;
  times.sort((a, b) => a - b);
  const percentile = p => times[Math.ceil(p * times.length) - 1].toFixed(1);
  console.log(`${requests} GET ${path}, ${clients} clients: ${(requests / seconds).toFixed(1)} req/s, ` +
    `p50 ${percentile(0.5)} ms, p95 ${percentile(0.95)} ms, server CPU ticks ${cpuTicks() - cpu}`);
} finally {
  agent.destroy();
}
