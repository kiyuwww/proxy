// Optional local integration test: playwright-core + Chromium, ALLOW_LOOPBACK_IPS=1.
// Run in the same network namespace as an isolated test server with a disposable DB.
import { chromium } from "playwright-core";
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import assert from "node:assert/strict";

const base = "http://127.0.0.1:" + (process.argv[2] || 8080);
const site = createServer((req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.url === "/ready.js") {
    res.setHeader("Content-Type", "application/javascript");
    res.end('document.querySelector("main").textContent = "site loaded"');
  } else {
    res.setHeader("Content-Type", "text/html");
    res.end('<!doctype html><main>loading</main><script src="/ready.js"></script>');
  }
});
await new Promise(resolve => site.listen(0, "127.0.0.1", resolve));
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || "/usr/bin/chromium" });
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(15000);
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  page.on("console", m => {
    if (m.type() === "error" && !m.text().includes("401")) console.error(m.text().slice(0, 300));
  });
  const requests = [];
  page.on("request", r => requests.push(new URL(r.url()).pathname));
  await page.goto(base, { waitUntil: "domcontentloaded" });
  await page.locator("#auth-username").waitFor();
  console.log("Requests before login:", requests.join(", "));
  assert.ok(!requests.some(path => /^\/(scram|baremux|libcurl)\//.test(path)));
  assert.equal(await page.evaluate(() => crossOriginIsolated), true);
  const username = "browser_" + randomUUID().slice(0, 8);
  const password = randomUUID();
  await page.fill("#auth-username", username);
  await page.fill("#auth-password", password);
  await page.click("#register-btn");
  const search = page.locator("#sj-address");
  for (const host of ["localhost", "127.0.0.1", "localhost"]) {
    await search.waitFor();
    const start = Date.now();
    await search.fill(`http://${host}:${site.address().port}/`);
    await search.press("Enter");
    await page.frameLocator("#sj-frame").getByText("site loaded", { exact: true }).waitFor();
    assert.equal(await page.locator("#sj-frame").count(), 1);
    console.log("PASS browser navigation", host, Date.now() - start, "ms");
    if (host === "localhost") {
      await page.click("#back-btn");
      assert.equal(await page.locator("#sj-frame").count(), 0);
    } else await page.reload({ waitUntil: "domcontentloaded" });
  }
  await page.click("#logout-btn");
  await page.locator("#auth-username").waitFor();
  await page.fill("#auth-username", username);
  await page.fill("#auth-password", password);
  await page.click("#login-btn");
  await search.waitFor();
  assert.deepEqual(errors, []);
  console.log("PASS logout, login, no uncaught page errors");
} finally {
  await browser.close();
  site.close();
}
