"use strict";

const form = document.getElementById("sj-form");
const address = document.getElementById("sj-address");
const searchEngine = document.getElementById("sj-search-engine");
const statusLine = document.getElementById("sj-error");
const back = document.getElementById("back-btn");

function loadScript(src) {
	return new Promise((resolve, reject) => {
		const script = document.createElement("script");
		script.src = src;
		script.onload = resolve;
		script.onerror = () => {
			script.remove();
			reject(new Error("Не удалось загрузить " + src));
		};
		document.head.append(script);
	});
}

let controller, connection, ready, frame;
async function initialize() {
	if (!navigator.serviceWorker || !window.SharedWorker) {
		throw new Error("Для открытия сайтов нужны HTTPS и поддержка Service Worker и Shared Worker.");
	}
	await Promise.all([
		typeof $scramjetLoadController === "undefined" && loadScript("/scram/scramjet.all.js"),
		typeof BareMux === "undefined" && loadScript("/baremux/index.js"),
	]);
	if (!controller) {
		const { ScramjetController } = $scramjetLoadController();
		const instance = new ScramjetController({
			prefix: "/scramjet/",
			files: {
				wasm: "/scram/scramjet.wasm.wasm",
				all: "/scram/scramjet.all.js",
				sync: "/scram/scramjet.sync.js",
			},
		});
		// Commit the configuration in IndexedDB before starting the service worker.
		await instance.init();
		controller = instance;
	}
	connection ??= new BareMux.BareMuxConnection("/baremux/worker.js");
	await Promise.all([registerSW(), configureTransport()]);
}

async function configureTransport() {
	const transport = "/libcurl/index.mjs";
	if (await connection.getTransport() === transport) return;
	const protocol = location.protocol === "https:" ? "wss:" : "ws:";
	await connection.setTransport(transport, [{ websocket: protocol + "//" + location.host + "/wisp/" }]);
}

function prepare() {
	if (!ready) {
		let timer;
		const timeout = new Promise((_, reject) => {
			timer = setTimeout(() => reject(new Error("Запуск занял слишком много времени. Повторите попытку.")), 30000);
		});
		ready = Promise.race([initialize(), timeout]).catch(err => {
			ready = undefined;
			throw err;
		}).finally(() => clearTimeout(timer));
	}
	return ready;
}

// Do not download the proxy engine for the sign-in form. Start it while the
// authenticated user types, sharing one initialization with an immediate submit.
document.addEventListener("session-ready", () => {
	prepare().catch(err => { statusLine.textContent = err.message; });
}, { once: true });

function returnToSearch() {
	frame?.frame.remove();
	frame = undefined;
	back.classList.add("hidden");
	form.inert = false;
	address.focus();
	address.select();
}
back.addEventListener("click", returnToSearch);

form.addEventListener("submit", async event => {
	event.preventDefault();
	const input = address.value.trim();
	if (!input || form.inert) return;
	form.inert = true;
	statusLine.textContent = "Открываем сайт…";
	try {
		await prepare();
		frame = controller.createFrame();
		frame.frame.id = "sj-frame";
		frame.frame.title = "Открытый сайт";
		document.body.appendChild(frame.frame);
		frame.go(search(input, searchEngine.value));
		statusLine.textContent = "";
		back.classList.remove("hidden");
	} catch (err) {
		returnToSearch();
		statusLine.textContent = err.message || "Не удалось открыть сайт. Повторите попытку.";
	}
});
