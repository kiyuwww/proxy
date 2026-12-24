"use strict";
/**
 *
 * @param {string} input
 * @param {string} template Template for a search query.
 * @returns {string} Fully qualified URL
 */
function search(input, template) {
	input = input.trim();
	try {
		const explicit = /^https?:\/\//i.test(input);
		const url = new URL(explicit ? input : `https://${input}`);
		if (!url.username && !url.password &&
			(explicit || url.hostname.includes(".") || url.hostname.startsWith("["))) {
			return url.href;
		}
	} catch { /* Treat ordinary text as a query. */ }
	return template.replace("%s", encodeURIComponent(input));
}
