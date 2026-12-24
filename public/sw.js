importScripts("/scram/scramjet.all.js");

const { ScramjetServiceWorker } = $scramjetLoadWorker();
const prefix = location.origin + "/scramjet/";
const wasm = location.origin + "/scram/scramjet.wasm.wasm";
let configReady, wasmScript;

function loadConfig() {
	configReady ??= scramjet.loadConfig().catch(err => {
		configReady = undefined;
		throw err;
	});
	return configReady;
}

// On worker restart the controller may post its configuration before the first
// fetch. Begin loading the rewriter before Scramjet handles that message.
self.addEventListener("message", event => {
	if (event.data?.scramjet$type === "loadConfig") event.waitUntil(loadConfig());
});
const scramjet = new ScramjetServiceWorker();
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));

async function handleRequest(event) {
	await loadConfig();
	if (!scramjet.route(event)) return fetch(event.request);
	if (event.request.method === "GET" && event.request.url === wasm) {
		// The pinned Scramjet worker turns the same WASM into a JS bootstrap
		// for every document. Keep one generated copy per worker lifetime.
		wasmScript ??= scramjet.fetch(event).then(async response => {
			if (!response.ok) throw new Error("WASM bootstrap failed");
			return { body: await response.arrayBuffer(), headers: response.headers };
		}).catch(err => {
			wasmScript = undefined;
			throw err;
		});
		const { body, headers } = await wasmScript;
		return new Response(body, { headers });
	}
	return scramjet.fetch(event);
}

self.addEventListener("fetch", event => {
	// Leave the UI, /api, and ordinary browser cache revalidation to the browser.
	const url = event.request.url;
	if (url.startsWith(prefix) || url === wasm) event.respondWith(handleRequest(event));
});
