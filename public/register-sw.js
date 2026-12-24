"use strict";
const stockSW = "/sw.js";

/**
 * List of hostnames that are allowed to run serviceworkers on http://
 */
const swAllowedHostnames = ["localhost", "127.0.0.1"];

async function registerSW() {
	if (!navigator.serviceWorker) {
		if (
			location.protocol !== "https:" &&
			!swAllowedHostnames.includes(location.hostname)
		)
			throw new Error("Для открытия сайтов требуется HTTPS.");

		throw new Error("Браузер не поддерживает Service Worker.");
	}

	await navigator.serviceWorker.register(stockSW);
	await navigator.serviceWorker.ready;
}
