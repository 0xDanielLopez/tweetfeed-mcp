#!/usr/bin/env node
// tweetfeed-mcp integration tests.
// Usage: MCP_URL=https://mcp.tweetfeed.live node test/test.mjs
//        (or MCP_URL=http://localhost:8787 for local dev)

// Default to the deployed prod MCP so a bare `npm test` never silently tests a
// stray local dev server (e.g. an unrelated `wrangler dev` on :8787). Set
// MCP_URL=http://localhost:8787 explicitly for local dev.
const URL_ENDPOINT = process.env.MCP_URL || "https://mcp.tweetfeed.live";

let passed = 0;
let failed = 0;
const failures = [];

async function rpc(method, params, id = 1) {
	const body = { jsonrpc: "2.0", method, params, id };
	const r = await fetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify(body),
	});
	return { status: r.status, body: await r.json(), headers: Object.fromEntries(r.headers) };
}

function assert(cond, msg) {
	if (!cond) throw new Error(msg);
}

async function test(name, fn) {
	// Pace the suite under the CF rate-limit rule on mcp.tweetfeed.live (>50
	// requests / 10 s -> 429): 59 tests back-to-back trip it.
	await new Promise((r) => setTimeout(r, 250));
	try {
		await fn();
		console.log(`  ✓ ${name}`);
		passed++;
	} catch (e) {
		console.log(`  ✗ ${name}\n      ${e.message}`);
		failed++;
		failures.push({ name, error: e.message });
	}
}

console.log(`\nTarget: ${URL_ENDPOINT}\n`);

console.log("## Protocol handshake");

await test("initialize returns server info + protocol version + tools/resources/prompts capabilities", async () => {
	const r = await rpc("initialize", {
		protocolVersion: "2025-03-26",
		capabilities: {},
		clientInfo: { name: "tweetfeed-mcp-test", version: "1" },
	});
	assert(r.status === 200, `HTTP ${r.status}`);
	assert(r.body.jsonrpc === "2.0", "missing jsonrpc version");
	assert(r.body.id === 1, `wrong id: ${r.body.id}`);
	assert(r.body.result, `no result: ${JSON.stringify(r.body.error)}`);
	assert(r.body.result.serverInfo?.name === "tweetfeed-mcp", "wrong server name");
	assert(r.body.result.protocolVersion === "2025-03-26", "wrong protocol version");
	assert(r.body.result.capabilities?.tools !== undefined, "missing tools capability");
	assert(r.body.result.capabilities?.resources !== undefined, "missing resources capability");
	assert(r.body.result.capabilities?.prompts !== undefined, "missing prompts capability");
});

await test("ping returns empty result", async () => {
	const r = await rpc("ping", {});
	assert(r.body.result !== undefined, "no result");
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
});

console.log("\n## Tool discovery");

await test("tools/list includes all 14 tools", async () => {
	const r = await rpc("tools/list", {});
	assert(r.body.result?.tools, "no tools");
	const names = r.body.result.tools.map((t) => t.name);
	for (const expected of [
		"query_iocs",
		"check_url",
		"check_ip",
		"check_hash",
		"list_recent_iocs",
		"get_tag_info",
		"get_trending",
		"enrich_ioc",
		"get_campaigns",
		"get_campaign_iocs",
		"get_trends",
		"get_feed_status",
		"search",
		"fetch",
	]) {
		assert(names.includes(expected), `missing ${expected}: ${names}`);
	}
});

await test("each tool has inputSchema + description", async () => {
	const r = await rpc("tools/list", {});
	for (const tool of r.body.result.tools) {
		assert(tool.description?.length > 10, `${tool.name} missing description`);
		assert(tool.inputSchema?.type === "object", `${tool.name} missing object schema`);
	}
});

await test("every tool declares annotations.readOnlyHint (14 tools, all read-only)", async () => {
	const r = await rpc("tools/list", {});
	const tools = r.body.result.tools;
	for (const tool of tools) {
		assert(tool.annotations?.readOnlyHint === true, `${tool.name} missing annotations.readOnlyHint`);
	}
	assert(tools.length === 14, `expected 14 tools, got ${tools.length}`);
});

await test("every tool declares a short title (top-level and annotations.title)", async () => {
	const r = await rpc("tools/list", {});
	for (const tool of r.body.result.tools) {
		assert(typeof tool.title === "string" && tool.title.length >= 3 && tool.title.length <= 40, `${tool.name} missing or bad title`);
		assert(tool.annotations?.title === tool.title, `${tool.name} annotations.title differs from title`);
	}
});

console.log("\n## query_iocs");

await test("query_iocs with just time=today returns IOCs", async () => {
	const r = await rpc("tools/call", {
		name: "query_iocs",
		arguments: { time: "today", limit: 5 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	assert(text.length > 20, `short response: ${text.substring(0, 100)}`);
});

await test("query_iocs with tag+type filter", async () => {
	const r = await rpc("tools/call", {
		name: "query_iocs",
		arguments: { time: "week", tag: "phishing", type: "url", limit: 3 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
});

await test("query_iocs rejects invalid time", async () => {
	const r = await rpc("tools/call", {
		name: "query_iocs",
		arguments: { time: "decade" },
	});
	assert(r.body.error, `expected error, got: ${JSON.stringify(r.body)}`);
	assert(r.body.error.code === -32602, `wrong error code: ${r.body.error.code}`);
});

await test("query_iocs rejects invalid type", async () => {
	const r = await rpc("tools/call", {
		name: "query_iocs",
		arguments: { time: "today", type: "dwarf" },
	});
	assert(r.body.error, `expected error, got: ${JSON.stringify(r.body)}`);
});

console.log("\n## check_url");

await test("check_url with common substring returns matches", async () => {
	const r = await rpc("tools/call", {
		name: "check_url",
		arguments: { url: ".com" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	// ".com" is so common that "Found N URL match(es)" should appear.
	assert(text.includes("Found"), `expected matches, got: ${text.substring(0, 200)}`);
});

await test("check_url with unlikely substring returns NOT found", async () => {
	const r = await rpc("tools/call", {
		name: "check_url",
		arguments: { url: "definitely-not-a-real-string-xyz-9999" },
	});
	const text = r.body.result.content[0]?.text ?? "";
	assert(text.includes("NOT found"), `expected NOT found: ${text}`);
});

await test("check_url rejects empty string", async () => {
	const r = await rpc("tools/call", {
		name: "check_url",
		arguments: { url: "" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

console.log("\n## check_ip");

await test("check_ip with substring '.' returns matches", async () => {
	const r = await rpc("tools/call", {
		name: "check_ip",
		arguments: { ip: "." },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	// "." matches every IPv4; should always have results in a healthy month.
	// Match the cardinal, not a bare "found": the same response also carries
	// "NOT found (exact match, past 365 days)" and the zero-match branch emits
	// "NOT found by substring", so a substring check would pass on 0 matches.
	assert(
		/found \d+ substring match\(es\)/.test(text),
		`expected matches, got: ${text.substring(0, 200)}`,
	);
});

await test("check_ip rejects empty string", async () => {
	const r = await rpc("tools/call", {
		name: "check_ip",
		arguments: { ip: "" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS`);
});

console.log("\n## check_hash");

await test("check_hash valid md5 length runs (likely NOT found)", async () => {
	const r = await rpc("tools/call", {
		name: "check_hash",
		arguments: { hash: "d41d8cd98f00b204e9800998ecf8427e" }, // empty-string MD5
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	// Empty-string MD5 is too generic, almost certainly NOT in the wild feed.
});

await test("check_hash valid sha256 length runs", async () => {
	const r = await rpc("tools/call", {
		name: "check_hash",
		arguments: { hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
});

await test("check_hash rejects non-hex chars", async () => {
	const r = await rpc("tools/call", {
		name: "check_hash",
		arguments: { hash: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS`);
});

await test("check_hash rejects wrong-length hex", async () => {
	const r = await rpc("tools/call", {
		name: "check_hash",
		arguments: { hash: "abcdef0123456789" }, // 16 hex, neither MD5 nor SHA-256
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS`);
});

console.log("\n## list_recent_iocs");

await test("list_recent_iocs with recent since returns IOCs", async () => {
	const since = new Date(Date.now() - 3 * 24 * 3600 * 1000).toISOString().slice(0, 10);
	const r = await rpc("tools/call", {
		name: "list_recent_iocs",
		arguments: { since, limit: 5 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	// Healthy feed: 3 days back should always have IOCs.
	assert(text.includes("match"), `expected matches, got: ${text.substring(0, 200)}`);
});

await test("list_recent_iocs rejects malformed date", async () => {
	const r = await rpc("tools/call", {
		name: "list_recent_iocs",
		arguments: { since: "not-a-date" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS`);
});

await test("list_recent_iocs rejects calendar-impossible date", async () => {
	const r = await rpc("tools/call", {
		name: "list_recent_iocs",
		arguments: { since: "2026-02-30" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS`);
});

await test("list_recent_iocs accepts type filter", async () => {
	const since = new Date(Date.now() - 3 * 24 * 3600 * 1000).toISOString().slice(0, 10);
	const r = await rpc("tools/call", {
		name: "list_recent_iocs",
		arguments: { since, type: "url", limit: 3 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
});

function cursorJson(r) {
	const text = r.body.result?.content?.[0]?.text ?? "";
	const i = text.indexOf("\n\n{");
	assert(i > 0, `no JSON block in cursor answer: ${text.slice(0, 200)}`);
	return { text, doc: JSON.parse(text.slice(i + 2)) };
}

await test("list_recent_iocs cursor mode: datetime since -> oldest first + window_end/has_more/resume_since", async () => {
	const since = new Date(Date.now() - 3 * 24 * 3600 * 1000).toISOString().slice(0, 19) + "Z";
	const r = await rpc("tools/call", { name: "list_recent_iocs", arguments: { since, limit: 5 } });
	const { text, doc } = cursorJson(r);
	assert(/^\d+ IOC\(s\) match since=/.test(text), `count must stay at the front: ${text.slice(0, 80)}`);
	assert(doc.order === "oldest_first", `order: ${doc.order}`);
	assert(doc.has_more === true, "3 days of feed must not fit in 5 rows");
	assert(Array.isArray(doc.iocs) && doc.iocs.length >= 5, `iocs: ${doc.iocs?.length}`);
	const dates = doc.iocs.map((x) => x.date);
	assert(dates.every((d, i) => i === 0 || dates[i - 1] <= d), `not oldest first: ${dates}`);
	assert(dates[0] >= since.replace("T", " ").replace("Z", ""), `row before since: ${dates[0]}`);
	assert(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(doc.resume_since), `resume_since: ${doc.resume_since}`);
	assert(doc.window_end && doc.window_end >= doc.resume_since, `window_end ${doc.window_end} < resume ${doc.resume_since}`);
	assert(JSON.stringify(doc.dedupe_key) === JSON.stringify(["date", "user", "type", "value"]), "dedupe_key");
});

await test("list_recent_iocs cursor paging: page 2 starts after page 1 without splitting a second", async () => {
	const since = new Date(Date.now() - 2 * 24 * 3600 * 1000).toISOString().slice(0, 19) + "Z";
	const p1 = cursorJson(await rpc("tools/call", { name: "list_recent_iocs", arguments: { since, limit: 7 } })).doc;
	assert(p1.has_more, "expected more than 7 rows in 2 days");
	const last = p1.iocs[p1.iocs.length - 1].date;
	assert(p1.resume_since === new Date(Date.parse(last.replace(" ", "T") + "Z") + 1000).toISOString().slice(0, 19) + "Z",
		`resume_since ${p1.resume_since} != last ${last} + 1 s`);
	const p2 = cursorJson(await rpc("tools/call", { name: "list_recent_iocs", arguments: { since: p1.resume_since, limit: 7 } })).doc;
	assert(p2.iocs.length > 0, "page 2 empty");
	assert(p2.iocs[0].date > last, `page 2 starts at ${p2.iocs[0].date}, page 1 ended at ${last}: same second split or overlap`);
});

await test("list_recent_iocs cursor end of window: has_more false, resume_since = window_end - 48 h", async () => {
	const apiRes = await fetch("https://api.tweetfeed.live/v1/month");
	const windowEnd = apiRes.headers.get("x-result-window-end");
	assert(windowEnd, "ground truth missing x-result-window-end");
	const since = new Date(Date.parse(windowEnd.replace(" ", "T") + "Z") - 3600 * 1000).toISOString().slice(0, 19) + "Z";
	const { doc } = cursorJson(await rpc("tools/call", { name: "list_recent_iocs", arguments: { since, limit: 1000 } }));
	assert(doc.has_more === false, "last hour must fit in 1000 rows");
	const want = new Date(Date.parse(doc.window_end) - 48 * 3600 * 1000).toISOString().slice(0, 19) + "Z";
	assert(doc.resume_since === want, `resume_since ${doc.resume_since} != window_end - 48 h ${want}`);
});

await test("list_recent_iocs rejects an impossible datetime", async () => {
	for (const since of ["2026-02-30T00:00:00Z", "2026-11-19T25:00:00Z", "2026-11-19T10:00:00+0x"]) {
		const r = await rpc("tools/call", { name: "list_recent_iocs", arguments: { since } });
		assert(r.body.error?.code === -32602, `expected INVALID_PARAMS for ${since}: ${JSON.stringify(r.body).slice(0, 200)}`);
	}
});

console.log("\n## Result-cap honesty (x-result-truncated)");

await test("query_iocs time=month surfaces the real window when the API truncates", async () => {
	// Ground truth: hit the same unfiltered /v1/month route the tool uses and
	// read api-worker's own honesty headers directly, instead of hardcoding an
	// assumption about today's corpus size. The month feed currently runs
	// ~15k rows/30d against a 10k cap (see CLAUDE.md), so this is expected to
	// be truncated most of the time, but the test adapts either way.
	const apiRes = await fetch("https://api.tweetfeed.live/v1/month");
	const truncated = apiRes.headers.get("x-result-truncated") === "true";
	const windowStart = apiRes.headers.get("x-result-window-start");

	const r = await rpc("tools/call", {
		name: "query_iocs",
		arguments: { time: "month", limit: 2 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	// The leading count must stay parseable and unmodified - the caveat is an
	// addition, never a replacement.
	assert(/^\d+ IOC\(s\) matched time=month/.test(text), `count must stay at the front: ${text.slice(0, 80)}`);

	if (!truncated) {
		// Corpus has shrunk below the cap - must NOT falsely claim truncation.
		assert(!text.includes("CAVEAT"), `unexpected caveat when not truncated: ${text.slice(0, 300)}`);
		return;
	}
	assert(text.includes("CAVEAT"), `expected truncation caveat, got: ${text.slice(0, 300)}`);
	assert(text.includes("10,000-row cap"), `expected cap mention: ${text.slice(0, 300)}`);
	assert(windowStart && text.includes(windowStart), `expected real window-start (${windowStart}) named: ${text.slice(0, 400)}`);
	assert(text.includes("feeds/month.csv"), `expected CSV escape hatch: ${text.slice(0, 400)}`);
	assert(text.includes("type="), `expected type= filter escape hatch: ${text.slice(0, 400)}`);
});

await test("list_recent_iocs warns explicitly when 'since' predates the real window start", async () => {
	// Ground truth again, then pick a 'since' one day before the real window
	// start - guaranteed to predate it regardless of whether that start is
	// pushed forward by cap truncation or is just the natural 30-day boundary.
	const apiRes = await fetch("https://api.tweetfeed.live/v1/month");
	const windowStart = apiRes.headers.get("x-result-window-start");
	assert(windowStart, "ground-truth request missing x-result-window-start");
	const windowStartDate = windowStart.slice(0, 10);
	const since = new Date(new Date(windowStartDate + "T00:00:00Z").getTime() - 24 * 3600 * 1000)
		.toISOString()
		.slice(0, 10);

	const r = await rpc("tools/call", {
		name: "list_recent_iocs",
		arguments: { since, limit: 2 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	assert(/^\d+ IOC\(s\) match since=/.test(text), `count must stay at the front: ${text.slice(0, 80)}`);
	assert(text.includes("does NOT cover"), `expected explicit non-coverage warning: ${text.slice(0, 400)}`);
	assert(text.includes(since), `expected requested since echoed back: ${text.slice(0, 400)}`);
	assert(text.includes(windowStart), `expected real window-start named: ${text.slice(0, 400)}`);
});

console.log("\n## get_tag_info");

await test("get_tag_info for 'phishing' returns counts + recent IOCs", async () => {
	const r = await rpc("tools/call", {
		name: "get_tag_info",
		arguments: { tag: "phishing", limit: 3 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const data = JSON.parse(r.body.result.content[0].text);
	assert(data.tag === "phishing", `wrong tag: ${data.tag}`);
	assert(typeof data.counts === "object", "missing counts");
	assert(Array.isArray(data.recent_iocs), "missing recent_iocs");
	// Phishing is the highest-volume tag; counts.month should always be > 0.
	assert(data.counts.month > 0, `expected phishing month count > 0, got ${data.counts.month}`);
});

await test("get_tag_info handles tag with leading '#'", async () => {
	const r = await rpc("tools/call", {
		name: "get_tag_info",
		arguments: { tag: "#phishing", limit: 3 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const data = JSON.parse(r.body.result.content[0].text);
	assert(data.counts?.month > 0, "expected month count > 0 with leading '#'");
	// Regression: the '#' must be normalised before the /v1/month fetch, else
	// the API tag-matcher (which strips '#' from rows) returns 0 and both
	// total_in_month and recent_iocs come back empty for a '#'-prefixed tag.
	assert(data.total_in_month > 0, "expected total_in_month > 0 with leading '#'");
	assert(data.recent_iocs.length > 0, "expected recent_iocs non-empty with leading '#'");
});

await test("get_tag_info missing 'tag' returns INVALID_PARAMS", async () => {
	const r = await rpc("tools/call", { name: "get_tag_info", arguments: {} });
	assert(r.body.error?.code === -32602, `expected -32602, got ${r.body.error?.code}`);
});

console.log("\n## get_trending");

await test("get_trending(today) returns top_tags + types", async () => {
	const r = await rpc("tools/call", {
		name: "get_trending",
		arguments: { window: "today", limit: 5 },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const data = JSON.parse(r.body.result.content[0].text);
	assert(data.window === "today", `wrong window: ${data.window}`);
	assert(Array.isArray(data.top_tags), "missing top_tags");
	assert(Array.isArray(data.types), "missing types");
	assert(data.top_tags.length <= 5, `top_tags should respect limit (got ${data.top_tags.length})`);
});

await test("get_trending rejects invalid window", async () => {
	const r = await rpc("tools/call", {
		name: "get_trending",
		arguments: { window: "decade" },
	});
	assert(r.body.error?.code === -32602, `expected -32602, got ${r.body.error?.code}`);
});

console.log("\n## enrich_ioc");

await test("enrich_ioc auto-detects md5 hash", async () => {
	// Use a definitely-not-in-feed hash to test the not-found branch + auto-detect.
	const r = await rpc("tools/call", {
		name: "enrich_ioc",
		arguments: { value: "0123456789abcdef0123456789abcdef" }, // 32 hex = MD5
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.includes("md5"), `expected md5 detection: ${text.slice(0, 200)}`);
});

await test("enrich_ioc auto-detects ipv4", async () => {
	const r = await rpc("tools/call", {
		name: "enrich_ioc",
		arguments: { value: "1.2.3.4" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.includes("ip"), `expected ip detection: ${text.slice(0, 200)}`);
});

await test("enrich_ioc says when an IDN matched in its other spelling (matched_as)", async () => {
	// Posted 21-12-2026 in Unicode (griñanasesoria.com); the blocklists export it as
	// xn--. Leaves the 365-day window around 21-12-2027: pick a newer IDN then.
	const r = await rpc("tools/call", {
		name: "enrich_ioc",
		arguments: { value: "xn--grianasesoria-kkb.com" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0].text;
	assert(text.includes('matched as "griñanasesoria.com"'), `expected matched_as: ${text.slice(0, 300)}`);
});

await test("enrich_ioc rejects undetectable input", async () => {
	const r = await rpc("tools/call", {
		name: "enrich_ioc",
		arguments: { value: "this is just a sentence with spaces" },
	});
	assert(r.body.error?.code === -32602, `expected -32602, got ${r.body.error?.code}`);
});

console.log("\n## get_campaigns");

await test("get_campaigns runs (tolerant of upstream /v1/campaigns not deployed yet)", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaigns",
		arguments: { limit: 5 },
	});
	// /v1/campaigns is being added in parallel and may not be live yet, in which
	// case the MCP surfaces the upstream non-200 as an INTERNAL error. Both a
	// normal tool response and that specific error are valid pre-cutover states.
	assert(r.body.result?.content || r.body.error, `expected result or error: ${JSON.stringify(r.body)}`);
	if (r.body.result?.content) {
		const text = r.body.result.content[0]?.text ?? "";
		assert(text.length > 10, `unexpectedly short response: ${text}`);
	} else {
		assert(r.body.error.code === -32603, `expected INTERNAL error code, got: ${r.body.error.code}`);
	}
});

await test("get_campaigns with no args (default) stays well under a client's 25k-token cap", async () => {
	const r = await rpc("tools/call", { name: "get_campaigns", arguments: {} });
	if (!r.body.result?.content) return; // same pre-cutover tolerance as the test above
	const text = r.body.result.content[0].text;
	assert(text.length < 40000, `default-args response too large: ${text.length} chars`);
});

await test("get_campaigns rejects invalid min_confidence", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaigns",
		arguments: { min_confidence: "extreme" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

console.log("\n## get_campaign_iocs");

await test("get_campaign_iocs rejects a malformed campaign_id without hitting upstream", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaign_iocs",
		arguments: { campaign_id: "tfc-XYZ" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

await test("get_campaign_iocs rejects a path-traversal campaign_id", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaign_iocs",
		arguments: { campaign_id: "../x" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

await test("get_campaign_iocs rejects a missing campaign_id", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaign_iocs",
		arguments: {},
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

await test("get_campaign_iocs rejects invalid type", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaign_iocs",
		arguments: { campaign_id: "tfc-1a2b3c4d5e6f", type: "wat" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

await test("get_campaign_iocs runs on a well-formed id (tolerant of upstream /v1/campaigns/<id> not deployed yet, or the id being unknown/expired)", async () => {
	const r = await rpc("tools/call", {
		name: "get_campaign_iocs",
		arguments: { campaign_id: "tfc-1a2b3c4d5e6f", limit: 5 },
	});
	// The route is being added upstream in parallel and this well-formed id
	// almost certainly isn't a real campaign, so a friendly "unknown/expired"
	// text response, a normal render, or an upstream INTERNAL error are all
	// valid pre-cutover outcomes - same tolerance as get_campaigns above.
	assert(r.body.result?.content || r.body.error, `expected result or error: ${JSON.stringify(r.body)}`);
	if (r.body.result?.content) {
		const text = r.body.result.content[0]?.text ?? "";
		assert(text.length > 10, `unexpectedly short response: ${text}`);
	} else {
		assert(r.body.error.code === -32603, `expected INTERNAL error code, got: ${JSON.stringify(r.body.error)}`);
	}
});

console.log("\n## get_trends");

await test("get_trends with no arguments (default 'all') returns every section", async () => {
	const r = await rpc("tools/call", { name: "get_trends", arguments: {} });
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	assert(text.includes("Daily volume"), `missing daily section: ${text.slice(0, 200)}`);
	assert(text.includes("Top movers"), `missing movers section: ${text.slice(0, 200)}`);
	assert(text.includes("Top abused TLDs"), `missing tlds section: ${text.slice(0, 200)}`);
	assert(text.includes("Novelty"), `missing novelty section: ${text.slice(0, 200)}`);
});

await test("get_trends section=daily returns only the daily block", async () => {
	const r = await rpc("tools/call", {
		name: "get_trends",
		arguments: { section: "daily" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	assert(text.includes("Daily volume"), `missing daily section: ${text.slice(0, 200)}`);
	assert(!text.includes("Top movers"), `unexpected movers section: ${text.slice(0, 200)}`);
});

await test("get_trends section=movers returns only the movers block", async () => {
	const r = await rpc("tools/call", {
		name: "get_trends",
		arguments: { section: "movers" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	assert(text.includes("Top movers"), `missing movers section: ${text.slice(0, 200)}`);
	assert(!text.includes("Daily volume"), `unexpected daily section: ${text.slice(0, 200)}`);
	// trends.json carries tweets/reporters per mover since 2026-11-11 (TF-6).
	assert(/tweets\s+accts/.test(text), `missing tweets/accts columns: ${text.slice(0, 300)}`);
});

await test("get_trends section=tlds returns only the tlds block", async () => {
	const r = await rpc("tools/call", {
		name: "get_trends",
		arguments: { section: "tlds" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	assert(text.includes("Top abused TLDs"), `missing tlds section: ${text.slice(0, 200)}`);
	assert(!text.includes("Novelty"), `unexpected novelty section: ${text.slice(0, 200)}`);
});

await test("get_trends section=novelty returns only the novelty block", async () => {
	const r = await rpc("tools/call", {
		name: "get_trends",
		arguments: { section: "novelty" },
	});
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	assert(text.includes("Novelty"), `missing novelty section: ${text.slice(0, 200)}`);
	assert(!text.includes("Top abused TLDs"), `unexpected tlds section: ${text.slice(0, 200)}`);
});

await test("get_trends rejects invalid section", async () => {
	const r = await rpc("tools/call", {
		name: "get_trends",
		arguments: { section: "decade" },
	});
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

console.log("\n## get_feed_status");

await test("get_feed_status returns a summary + full status document", async () => {
	const r = await rpc("tools/call", { name: "get_feed_status", arguments: {} });
	assert(r.body.result?.content, `no content: ${JSON.stringify(r.body)}`);
	const text = r.body.result.content[0]?.text ?? "";
	assert(text.startsWith("Pipeline:"), `missing Pipeline summary: ${text.slice(0, 200)}`);
	assert(text.includes("Sources:"), `missing Sources summary: ${text.slice(0, 200)}`);
});

console.log("\n## Error handling");

await test("unknown method returns METHOD_NOT_FOUND", async () => {
	const r = await rpc("nonexistent/method", {});
	assert(r.body.error?.code === -32601, `wrong error: ${JSON.stringify(r.body.error)}`);
});

await test("unknown tool returns METHOD_NOT_FOUND via tools/call", async () => {
	const r = await rpc("tools/call", { name: "nonexistent_tool", arguments: {} });
	assert(r.body.error?.code === -32601, `wrong error: ${JSON.stringify(r.body.error)}`);
});

console.log("\n## search / fetch (ChatGPT connector)");

await test("search rejects a missing query", async () => {
	const r = await rpc("tools/call", { name: "search", arguments: {} });
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

await test("search returns {results:[]} shape for gibberish", async () => {
	const r = await rpc("tools/call", {
		name: "search",
		arguments: { query: "zz-no-such-thing-9f8e7d" },
	});
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const structured = r.body.result?.structuredContent;
	assert(Array.isArray(structured?.results), `results not an array: ${JSON.stringify(r.body.result)}`);
	const fromText = JSON.parse(r.body.result.content[0].text);
	assert(JSON.stringify(fromText) === JSON.stringify(structured), "content[0].text does not match structuredContent");
});

await test("search finds the phishing tag", async () => {
	const r = await rpc("tools/call", { name: "search", arguments: { query: "phishing" } });
	const results = r.body.result?.structuredContent?.results ?? [];
	const hit = results.find((x) => x.id === "tag:phishing");
	assert(hit, `no tag:phishing result: ${JSON.stringify(results)}`);
	assert(hit.url === "https://tweetfeed.live/tag/phishing/", `wrong url: ${hit.url}`);
});

await test("search on a campaign id form does not hit unrelated sources", async () => {
	const r = await rpc("tools/call", { name: "search", arguments: { query: "tfc-000000000000" } });
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	assert(Array.isArray(r.body.result?.structuredContent?.results), "results not an array");
});

await test("fetch rejects an unknown id prefix", async () => {
	const r = await rpc("tools/call", { name: "fetch", arguments: { id: "doc:1" } });
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

await test("fetch rejects a missing id", async () => {
	const r = await rpc("tools/call", { name: "fetch", arguments: {} });
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

await test("fetch tag:phishing returns full document", async () => {
	const r = await rpc("tools/call", { name: "fetch", arguments: { id: "tag:phishing" } });
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const structured = r.body.result.structuredContent;
	assert(structured.id === "tag:phishing", `wrong id: ${structured.id}`);
	assert(typeof structured.title === "string", "title not a string");
	assert(typeof structured.text === "string", "text not a string");
	assert(structured.url.endsWith("/tag/phishing/"), `wrong url: ${structured.url}`);
	assert(structured.metadata?.counts && typeof structured.metadata.counts === "object", "missing metadata.counts");
	const fromText = JSON.parse(r.body.result.content[0].text);
	assert(fromText.id === "tag:phishing", "content[0].text id mismatch");
});

await test("fetch campaign:<malformed> rejected", async () => {
	const r = await rpc("tools/call", { name: "fetch", arguments: { id: "campaign:../etc" } });
	assert(r.body.error?.code === -32602, `expected INVALID_PARAMS, got: ${JSON.stringify(r.body)}`);
});

await test("fetch campaign:tfc-000000000000 (unknown) returns a valid document, not an error", async () => {
	const r = await rpc("tools/call", { name: "fetch", arguments: { id: "campaign:tfc-000000000000" } });
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const structured = r.body.result.structuredContent;
	assert(structured.id === "campaign:tfc-000000000000", `wrong id: ${structured.id}`);
	assert(/not/i.test(structured.text), `expected text to mention "not": ${structured.text}`);
});

await test("fetch ioc:example.com returns a document", async () => {
	const r = await rpc("tools/call", { name: "fetch", arguments: { id: "ioc:example.com" } });
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const structured = r.body.result.structuredContent;
	assert(structured.id === "ioc:example.com", `wrong id: ${structured.id}`);
	assert(structured.metadata?.type === "domain", `wrong metadata.type: ${structured.metadata?.type}`);
	assert(structured.url.includes("search/?q=example.com"), `wrong url: ${structured.url}`);
});

await test("GET with Accept: text/event-stream is 405", async () => {
	const r = await fetch(URL_ENDPOINT, { headers: { Accept: "text/event-stream" } });
	assert(r.status === 405, `expected 405, got ${r.status}`);
});

await test("POST notification returns 202 empty", async () => {
	const r = await fetch(URL_ENDPOINT, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
	});
	assert(r.status === 202, `expected 202, got ${r.status}`);
	const text = await r.text();
	assert(text === "", `expected empty body, got: ${JSON.stringify(text)}`);
});

console.log("\n## Prompts");

await test("prompts/list returns the 3 recipes with argument specs", async () => {
	const r = await rpc("prompts/list", {});
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const p = r.body.result?.prompts;
	assert(Array.isArray(p) && p.length === 3, `expected 3 prompts, got ${p?.length}`);
	const names = p.map((x) => x.name);
	for (const n of ["triage_ioc", "daily_brief", "campaign_summary"]) assert(names.includes(n), `missing prompt ${n}`);
	for (const x of p) assert(Array.isArray(x.arguments), `prompt ${x.name} lacks arguments array`);
	const triage = p.find((x) => x.name === "triage_ioc");
	assert(triage.arguments.some((a) => a.name === "ioc" && a.required === true), "triage_ioc: ioc not required");
});

await test("prompts/get triage_ioc returns a user message naming the IOC and enrich_ioc", async () => {
	const r = await rpc("prompts/get", { name: "triage_ioc", arguments: { ioc: "example.com" } });
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const m = r.body.result?.messages;
	assert(Array.isArray(m) && m.length === 1, `expected 1 message, got ${m?.length}`);
	assert(m[0].role === "user", `wrong role: ${m[0].role}`);
	assert(m[0].content?.type === "text", `wrong content type: ${m[0].content?.type}`);
	assert(m[0].content.text.includes("example.com"), "IOC not in prompt text");
	assert(m[0].content.text.includes("enrich_ioc"), "enrich_ioc not in prompt text");
	assert(typeof r.body.result.description === "string", "missing description");
});

await test("prompts/get triage_ioc without ioc is -32602", async () => {
	const r = await rpc("prompts/get", { name: "triage_ioc", arguments: {} });
	assert(r.body.error?.code === -32602, `expected -32602, got ${JSON.stringify(r.body.error ?? r.body.result).slice(0, 160)}`);
});

await test("prompts/get daily_brief defaults the window to today", async () => {
	const r = await rpc("prompts/get", { name: "daily_brief" });
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const text = r.body.result?.messages?.[0]?.content?.text ?? "";
	assert(text.includes('window "today"'), `default window missing: ${text.slice(0, 120)}`);
	assert(text.includes("get_feed_status") && text.includes("get_trends"), "brief recipe does not name its tools");
});

await test("prompts/get daily_brief rejects an unknown window with -32602", async () => {
	const r = await rpc("prompts/get", { name: "daily_brief", arguments: { window: "year" } });
	assert(r.body.error?.code === -32602, `expected -32602, got ${JSON.stringify(r.body.error ?? r.body.result).slice(0, 160)}`);
});

await test("prompts/get campaign_summary embeds the id and the STIX download link", async () => {
	const r = await rpc("prompts/get", { name: "campaign_summary", arguments: { campaign_id: "tfc-0123456789ab" } });
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const text = r.body.result?.messages?.[0]?.content?.text ?? "";
	assert(text.includes('campaign_id "tfc-0123456789ab"'), "campaign id not in prompt text");
	assert(text.includes("/v1/campaigns/tfc-0123456789ab.stix.json"), "STIX link not in prompt text");
});

await test("prompts/get campaign_summary rejects a malformed id with -32602", async () => {
	const r = await rpc("prompts/get", { name: "campaign_summary", arguments: { campaign_id: "nope" } });
	assert(r.body.error?.code === -32602, `expected -32602, got ${JSON.stringify(r.body.error ?? r.body.result).slice(0, 160)}`);
});

await test("prompts/get unknown prompt is -32602", async () => {
	const r = await rpc("prompts/get", { name: "nope", arguments: {} });
	assert(r.body.error?.code === -32602, `expected -32602, got ${JSON.stringify(r.body.error ?? r.body.result).slice(0, 160)}`);
});

console.log("\n## Resources");

const STATIC_RESOURCE_URIS = [
	"tweetfeed://status",
	"tweetfeed://counts",
	"tweetfeed://trends",
	"tweetfeed://campaigns",
	"tweetfeed://iocs/today",
	"tweetfeed://iocs/week",
	"tweetfeed://iocs/month",
];

await test("resources/list returns the 7 static resources with uri/name/mimeType", async () => {
	const r = await rpc("resources/list", {});
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const res = r.body.result?.resources;
	assert(Array.isArray(res) && res.length === 7, `expected 7 resources, got ${res?.length}`);
	for (const x of res) {
		assert(typeof x.uri === "string" && x.uri.startsWith("tweetfeed://"), `bad uri: ${x.uri}`);
		assert(typeof x.name === "string" && x.name, `missing name for ${x.uri}`);
		assert(x.mimeType === "application/json", `bad mimeType for ${x.uri}: ${x.mimeType}`);
	}
	const uris = res.map((x) => x.uri);
	for (const u of STATIC_RESOURCE_URIS) assert(uris.includes(u), `missing ${u}`);
	assert(new Set(res.map((x) => x.name)).size === 7, "resource names are not unique");
});

await test("resources/templates/list returns the iocs-by-type and campaign templates", async () => {
	const r = await rpc("resources/templates/list", {});
	assert(!r.body.error, `unexpected error: ${JSON.stringify(r.body.error)}`);
	const t = r.body.result?.resourceTemplates;
	assert(Array.isArray(t) && t.length === 2, `expected 2 templates, got ${t?.length}`);
	const ut = t.map((x) => x.uriTemplate);
	assert(ut.includes("tweetfeed://iocs/{time}/{type}"), `missing iocs template: ${ut}`);
	assert(ut.includes("tweetfeed://campaigns/{id}"), `missing campaign template: ${ut}`);
});

async function readResource(uri) {
	const r = await rpc("resources/read", { uri });
	assert(!r.body.error, `unexpected error for ${uri}: ${JSON.stringify(r.body.error)}`);
	const c = r.body.result?.contents;
	assert(Array.isArray(c) && c.length === 1, `expected 1 content item for ${uri}, got ${c?.length}`);
	assert(c[0].uri === uri, `uri not echoed for ${uri}: ${c[0].uri}`);
	assert(c[0].mimeType === "application/json", `bad mimeType for ${uri}: ${c[0].mimeType}`);
	return JSON.parse(c[0].text);
}

await test("resources/read tweetfeed://status returns the /v1/status document", async () => {
	const doc = await readResource("tweetfeed://status");
	assert(doc && typeof doc === "object" && doc.artifacts, `status lacks artifacts: ${Object.keys(doc ?? {})}`);
});

await test("resources/read tweetfeed://counts returns an object", async () => {
	const doc = await readResource("tweetfeed://counts");
	assert(doc && typeof doc === "object" && !Array.isArray(doc), "counts is not an object");
});

await test("resources/read tweetfeed://iocs/today/url returns only type=url rows", async () => {
	const rows = await readResource("tweetfeed://iocs/today/url");
	assert(Array.isArray(rows), "rows is not an array");
	for (const row of rows) assert(row.type === "url", `non-url row: ${JSON.stringify(row).slice(0, 120)}`);
});

await test("resources/read tweetfeed://campaigns/{id} returns the campaign named in the index", async () => {
	const idx = await readResource("tweetfeed://campaigns");
	assert(Array.isArray(idx.campaigns) && idx.campaigns.length > 0, "campaign index is empty");
	const id = idx.campaigns[0].id;
	assert(/^tfc-[0-9a-f]{12}$/.test(id), `unexpected campaign id: ${id}`);
	const c = await readResource(`tweetfeed://campaigns/${id}`);
	assert(c.id === id || c.campaign?.id === id, `campaign id mismatch: ${JSON.stringify(c).slice(0, 120)}`);
});

await test("resources/read unknown campaign id is -32002 Resource not found", async () => {
	const r = await rpc("resources/read", { uri: "tweetfeed://campaigns/tfc-000000000000" });
	assert(r.body.error?.code === -32002, `expected -32002, got ${JSON.stringify(r.body.error ?? r.body.result).slice(0, 160)}`);
});

await test("resources/read unknown URI is -32002 Resource not found", async () => {
	const r = await rpc("resources/read", { uri: "tweetfeed://nope" });
	assert(r.body.error?.code === -32002, `expected -32002, got ${JSON.stringify(r.body.error ?? r.body.result).slice(0, 160)}`);
});

await test("resources/read rejects a window outside the template (year) with -32002", async () => {
	const r = await rpc("resources/read", { uri: "tweetfeed://iocs/year/url" });
	assert(r.body.error?.code === -32002, `expected -32002, got ${JSON.stringify(r.body.error ?? r.body.result).slice(0, 160)}`);
});

await test("resources/read without uri is -32602 invalid params", async () => {
	const r = await rpc("resources/read", {});
	assert(r.body.error?.code === -32602, `expected -32602, got ${JSON.stringify(r.body.error ?? r.body.result).slice(0, 160)}`);
});

console.log("\n## HTTP surface");

await test("GET / returns human-readable JSON", async () => {
	const r = await fetch(URL_ENDPOINT, { method: "GET" });
	assert(r.status === 200, `HTTP ${r.status}`);
	const body = await r.json();
	assert(body.service === "tweetfeed-mcp", `wrong service: ${body.service}`);
	assert(body.tools?.length >= 1, `no tools in landing: ${JSON.stringify(body)}`);
	assert(body.resources?.length === 7, `expected 7 resources in landing, got ${body.resources?.length}`);
	assert(body.resourceTemplates?.length === 2, `expected 2 resource templates in landing, got ${body.resourceTemplates?.length}`);
	assert(body.prompts?.length === 3, `expected 3 prompts in landing, got ${body.prompts?.length}`);
});

await test("GET /robots.txt returns permissive text robots file", async () => {
	const r = await fetch(new URL("/robots.txt", URL_ENDPOINT), { method: "GET" });
	assert(r.status === 200, `HTTP ${r.status}`);
	assert(
		(r.headers.get("content-type") ?? "").includes("text/plain"),
		`wrong content-type: ${r.headers.get("content-type")}`,
	);
	const text = await r.text();
	assert(text.startsWith("User-agent: *"), `wrong body: ${JSON.stringify(text)}`);
});

// ── MCP 2026-07-28 (per-request _meta, no handshake) ───────────────────────
console.log("\n## MCP 2026-07-28");

const MODERN = "2026-07-28";
const META = {
	"io.modelcontextprotocol/protocolVersion": MODERN,
	"io.modelcontextprotocol/clientInfo": { name: "tweetfeed-mcp-test", version: "1" },
	"io.modelcontextprotocol/clientCapabilities": {},
};

// Sends a well-formed 2026-07-28 request. `headers` overrides or (with null)
// removes a header, `meta` replaces params._meta (null: none).
async function modern(method, params = {}, { headers = {}, meta = META, id = 7 } = {}) {
	const name = params.name ?? params.uri;
	const h = {
		"Content-Type": "application/json",
		Accept: "application/json, text/event-stream",
		"MCP-Protocol-Version": MODERN,
		"Mcp-Method": method,
		...(name !== undefined && { "Mcp-Name": name }),
		...headers,
	};
	for (const k of Object.keys(h)) if (h[k] === null) delete h[k];
	await new Promise((r) => setTimeout(r, 200)); // several calls per test: same rate-limit rule as test()
	const r = await fetch(URL_ENDPOINT, {
		method: "POST",
		headers: h,
		body: JSON.stringify({ jsonrpc: "2.0", id, method, params: { ...params, _meta: meta ?? undefined } }),
	});
	return { status: r.status, body: await r.json() };
}
function assertError(r, status, code) {
	assert(r.status === status && r.body.error?.code === code, `expected HTTP ${status} / ${code}, got ${r.status}: ${JSON.stringify(r.body).slice(0, 200)}`);
	assert(r.body.id === 7, `error does not echo the id: ${r.body.id}`);
}

await test("server/discover advertises version, capabilities, identity and instructions", async () => {
	const r = await modern("server/discover");
	assert(r.status === 200 && r.body.id === 7, `HTTP ${r.status}`);
	const d = r.body.result;
	assert(JSON.stringify(d.supportedVersions) === JSON.stringify([MODERN]), `versions: ${d.supportedVersions}`);
	assert(d.resultType === "complete", `resultType: ${d.resultType}`);
	assert(d.capabilities?.tools && d.capabilities?.resources && d.capabilities?.prompts, "missing capabilities");
	assert(d._meta?.["io.modelcontextprotocol/serverInfo"]?.name === "tweetfeed-mcp", "missing serverInfo");
	assert(d.ttlMs > 0 && d.cacheScope === "public", "missing cache hints");
	const legacy = await rpc("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "t", version: "1" } });
	assert(d.instructions === legacy.body.result.instructions, "instructions differ from initialize");
});

await test("lists carry resultType and cache hints, and the same items as the handshake era", async () => {
	for (const [method, key] of [["tools/list", "tools"], ["prompts/list", "prompts"], ["resources/list", "resources"], ["resources/templates/list", "resourceTemplates"]]) {
		const { status, body } = await modern(method);
		assert(status === 200 && body.result?.resultType === "complete", `${method}: ${status}`);
		assert(Number.isInteger(body.result.ttlMs) && body.result.cacheScope === "public", `${method}: no cache hints`);
		const old = await rpc(method, {});
		assert(JSON.stringify(body.result[key]) === JSON.stringify(old.body.result[key]), `${method}: items differ`);
		assert(!("resultType" in old.body.result) && !("ttlMs" in old.body.result), `${method}: 2026-07-28 fields leaked into the old era`);
	}
});

await test("tools/call and prompts/get complete without cache hints; resources/read has them", async () => {
	const call = await modern("tools/call", { name: "get_trending", arguments: { window: "today" } });
	assert(call.body.result?.resultType === "complete" && call.body.result.content?.length > 0, JSON.stringify(call.body).slice(0, 200));
	assert(!("ttlMs" in call.body.result), "tools/call must not carry ttlMs");
	const prompt = await modern("prompts/get", { name: "daily_brief", arguments: {} });
	assert(prompt.body.result?.resultType === "complete" && prompt.body.result.messages?.length > 0, JSON.stringify(prompt.body).slice(0, 200));
	const read = await modern("resources/read", { uri: "tweetfeed://status" });
	assert(read.body.result?.contents?.length === 1 && read.body.result.ttlMs > 0, JSON.stringify(read.body).slice(0, 200));
});

await test("missing or contradicting headers -> 400 HeaderMismatch", async () => {
	const call = { name: "get_trending", arguments: { window: "today" } };
	for (const headers of [
		{ "MCP-Protocol-Version": null },
		{ "MCP-Protocol-Version": "2025-11-25" },
		{ "Mcp-Method": null },
		{ "Mcp-Method": "tools/list" },
		{ "Mcp-Name": null },
		{ "Mcp-Name": "query_iocs" },
		{ "Mcp-Name": "=?base64?%%%?=" },
	]) {
		assertError(await modern("tools/call", call, { headers }), 400, -32020);
	}
});

await test("Mcp-Name in its Base64 form is decoded before comparing", async () => {
	const encoded = `=?base64?${Buffer.from("tweetfeed://status").toString("base64")}?=`;
	const r = await modern("resources/read", { uri: "tweetfeed://status" }, { headers: { "Mcp-Name": encoded } });
	assert(r.status === 200 && r.body.result?.contents, JSON.stringify(r.body).slice(0, 200));
});

await test("incomplete _meta -> 400 invalid params", async () => {
	const { "io.modelcontextprotocol/clientCapabilities": _, ...noCapabilities } = META;
	assertError(await modern("tools/list", {}, { meta: noCapabilities }), 400, -32602);
	assertError(await modern("tools/list", {}, { meta: null }), 400, -32602);
});

await test("unknown version -> 400 with the versions to retry", async () => {
	const meta = { ...META, "io.modelcontextprotocol/protocolVersion": "2099-01-01" };
	const r = await modern("tools/list", {}, { meta, headers: { "MCP-Protocol-Version": "2099-01-01" } });
	assertError(r, 400, -32022);
	assert(r.body.error.data?.requested === "2099-01-01" && r.body.error.data.supported?.[0] === MODERN, JSON.stringify(r.body.error.data));
});

await test("methods this revision does not have -> 404, unknown tool or resource -> invalid params", async () => {
	for (const method of ["initialize", "ping", "no/such", "constructor"]) assertError(await modern(method), 404, -32601);
	assertError(await modern("tools/call", { name: "no_such_tool", arguments: {} }), 200, -32602);
	const missing = await modern("resources/read", { uri: "tweetfeed://nope" });
	assertError(missing, 200, -32602);
	assert(missing.body.error.data?.uri === "tweetfeed://nope", `no data.uri: ${JSON.stringify(missing.body.error)}`);
});

await test("a batch with a 2026-07-28 request, or a body that is no object -> 400", async () => {
	for (const body of [[{ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: META } }], [null], ["x"], null, "x"]) {
		const r = await fetch(URL_ENDPOINT, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
		assert(r.status === 400 && (await r.json()).error?.code === -32600, `${JSON.stringify(body)?.slice(0, 40)}: HTTP ${r.status}`);
	}
});

await test("a handshake-era client with its own version header is served as before", async () => {
	for (const version of ["2025-11-25", "2025-06-18"]) {
		const r = await fetch(URL_ENDPOINT, {
			method: "POST",
			headers: { "Content-Type": "application/json", "MCP-Protocol-Version": version, "Mcp-Method": "tools/list" },
			body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: { progressToken: 1 } } }),
		});
		const body = await r.json();
		assert(r.status === 200 && body.result?.tools?.length === 14 && !("resultType" in body.result), `${version}: HTTP ${r.status}`);
	}
	const r = await rpc("initialize", { protocolVersion: MODERN, capabilities: {}, clientInfo: { name: "t", version: "1" } });
	assert(r.body.result?.protocolVersion === "2025-11-25", `initialize must not negotiate ${MODERN}: ${r.body.result?.protocolVersion}`);
});

await test("a method that is no string -> 400, not a crash", async () => {
	assertError(await modern({ toString: 1 }, {}, { headers: { "Mcp-Method": "tools/list" } }), 400, -32600);
});

await test("initialize naming an old version in _meta still opens a handshake, and odd version headers are ignored", async () => {
	const post = (body, headers = {}) =>
		fetch(URL_ENDPOINT, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify({ jsonrpc: "2.0", id: 7, ...body }) }).then(async (r) => ({ status: r.status, body: await r.json() }));
	const params = { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "t", version: "1" } };
	const oldMeta = { ...META, "io.modelcontextprotocol/protocolVersion": "2025-11-25" };
	const init = await post({ method: "initialize", params: { ...params, _meta: oldMeta } });
	assert(init.status === 200 && init.body.result?.protocolVersion === "2025-11-25", `initialize: HTTP ${init.status}`);
	assertError(await post({ method: "initialize", params }, { "MCP-Protocol-Version": MODERN }), 400, -32020);
	for (const version of ["draft", "latest", "v1"]) {
		const r = await post({ method: "tools/list" }, { "MCP-Protocol-Version": version });
		assert(r.status === 200 && r.body.result?.tools?.length === 14, `${version}: HTTP ${r.status}`);
	}
});

await test("CORS preflight lets a browser send the MCP headers", async () => {
	const r = await fetch(URL_ENDPOINT, { method: "OPTIONS" });
	const allowed = (r.headers.get("access-control-allow-headers") ?? "").toLowerCase();
	for (const h of ["content-type", "mcp-protocol-version", "mcp-method", "mcp-name"]) assert(allowed.includes(h), `${h} not in: ${allowed}`);
});

// ── Summary ────────────────────────────────────────────────────────────────
console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
	console.log("\nFailures:");
	for (const f of failures) console.log(`  - ${f.name}: ${f.error}`);
	process.exit(1);
}
