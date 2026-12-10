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

describe("The console's plugin", () => {
	// RFC 9470: the level goes to the console as Lugh named it, and only when the person asks.
	it("offers the step-up a refused token needs, at the level Lugh named", async () => {
		const lugh = new FakeLugh();
		delete lugh.me.session;
		vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
			if (!String(input).endsWith("/api/v1/users")) return lugh.fetch(input, init);
			return new Response(JSON.stringify({ error: { code: "phr_required", message: "administering needs a passkey" } }), {
				status: 401,
				headers: {
					"Content-Type": "application/json",
					"WWW-Authenticate": 'Bearer error="insufficient_user_authentication", acr_values="urn:example:named-by-lugh"',
				},
			});
		});
		window.history.replaceState(null, "", `${BASE}/users`);
		const root = shadow();
		const host = console_();

		const unmount = plugin.mount(root, host);
		await waitFor(() => expect(root.querySelector(".notice[role=alert] button")).toBeTruthy());
		expect(host.reauthenticate).not.toHaveBeenCalled();
		root.querySelector<HTMLButtonElement>(".notice[role=alert] button")!.click();
		expect(host.reauthenticate).toHaveBeenCalledExactlyOnceWith("urn:example:named-by-lugh");
		unmount();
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
