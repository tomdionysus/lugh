import { waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { CONTRACT, type PluginHost } from "tir-admin-ui/contract";

import plugin from "./plugin";
import { FakeLugh } from "./test/fakeLugh";

// The plugin as the console mounts it (tir-admin's docs/plugins.md): in a shadow root, under the
// console's path for the service, with the console's token on every request to Lugh's origin.

const BASE = "/clusters/home/lugh";
const before = window.location.href;

afterEach(() => {
	window.history.replaceState(null, "", before);
	vi.unstubAllGlobals();
	document.body.replaceChildren();
});

const shadow = () => document.body.appendChild(document.createElement("div")).attachShadow({ mode: "open" });

const console_ = (): PluginHost => ({
	basePath: BASE,
	apiBase: "https://lugh.test",
	cluster: { id: "home", title: "Home" },
	accessToken: async () => "t0ken",
	reauthenticate: vi.fn(),
	log: { info: vi.fn(), error: vi.fn() },
});

// Lugh with a token it refuses on `path` for want of assurance, by the challenge given (RFC 9470).
function refusing(path: string, challenge: string) {
	const lugh = new FakeLugh();
	delete lugh.me.session;
	vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
		if (!String(input).endsWith(path)) return lugh.fetch(input, init);
		return new Response(JSON.stringify({ error: { code: "phr_required", message: "administering needs a passkey" } }), {
			status: 401,
			headers: { "Content-Type": "application/json", "WWW-Authenticate": `Bearer error="insufficient_user_authentication", ${challenge}` },
		});
	});
}

// The step-up the plugin offers, taken: what the console is then asked for.
async function steppedUp(at: string) {
	window.history.replaceState(null, "", `${BASE}${at}`);
	const root = shadow();
	const host = console_();
	const unmount = plugin.mount(root, host);
	await waitFor(() => expect(root.querySelector(".notice[role=alert] button")).toBeTruthy());
	const said = root.querySelector(".notice[role=alert]")!.textContent;
	// Only when the person asks: the page leaves, and what was typed would be lost.
	expect(host.reauthenticate).not.toHaveBeenCalled();
	root.querySelector<HTMLButtonElement>(".notice[role=alert] button")!.click();
	unmount();
	return { asked: vi.mocked(host.reauthenticate).mock.calls, said };
}

describe("The console's plugin", () => {
	// docs/plugins.md, "The module": the challenge's acr_values and max_age go to the console as they stand.
	it("offers the step-up a refused token needs, at the level Lugh named", async () => {
		refusing("/api/v1/users", 'acr_values="urn:example:named-by-lugh"');
		expect((await steppedUp("/users")).asked).toEqual([["urn:example:named-by-lugh", undefined]]);
	});

	it("offers a more recent sign-on when that is all the refusal asks, and says nothing of a passkey", async () => {
		refusing("/api/v1/users", 'max_age="300"');
		const { asked, said } = await steppedUp("/users");
		expect(asked).toEqual([[undefined, 300]]);
		expect(said).not.toMatch(/passkey/i);
	});

	it("passes a level and an age together, and an age of nothing as it stands", async () => {
		refusing("/api/v1/users", 'acr_values="urn:example:named-by-lugh", max_age="0"');
		expect((await steppedUp("/users")).asked).toEqual([["urn:example:named-by-lugh", 0]]);
	});

	// Before anyone is read there is no screen to carry the offer: it is still made, not lost.
	it("offers the step-up when the first read of the person is what Lugh refuses", async () => {
		refusing("/api/v1/me", 'acr_values="urn:example:named-by-lugh"');
		expect((await steppedUp("/")).asked).toEqual([["urn:example:named-by-lugh", undefined]]);
	});

	it("draws the screens in its root with the console's token, and takes them away again", async () => {
		const lugh = new FakeLugh();
		delete lugh.me.session;
		const asked: string[] = [];
		vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
			asked.push(String(input));
			return lugh.fetch(input, init);
		});
		window.history.replaceState(null, "", `${BASE}/users`);
		const root = shadow();
		const host = console_();

		expect(plugin.contract).toBe(CONTRACT);
		const unmount = plugin.mount(root, host);
		await waitFor(() => expect(root.querySelector(`a[href="${BASE}/groups"]`)).toBeTruthy());
		await waitFor(() => expect(lugh.asked).toContain("GET /api/v1/users"));
		expect(asked.every(one => one.startsWith("https://lugh.test/api/v1/"))).toBe(true);
		expect(lugh.bearers).toEqual(asked.map(() => "Bearer t0ken"));
		expect(root.adoptedStyleSheets[0].cssRules.length).toBeGreaterThan(0);

		unmount();
		expect(root.childElementCount).toBe(0);
	});
});
