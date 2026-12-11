import { cleanup, fireEvent, render, waitFor } from "@testing-library/react";
import { createBrowserRouter, RouterProvider } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiContext, browserTimer } from "tir-admin-ui";
import type { PluginHost } from "tir-admin-ui/contract";

import { API } from "./lib/API";
import plugin from "./plugin";
import { screens } from "./screens";
import { FakeLugh } from "./test/fakeLugh";

// Every screen, the same tests in both forms: on Lugh's own page, with a session, and as the
// console's plugin, in its shadow root, under its path, with its token.

type Form = { name: string; base: string; open: (lugh: FakeLugh) => ParentNode };

const standalone: Form = {
	name: "on Lugh's own page",
	base: "",
	open(lugh) {
		const place = { embedded: false, origin: "https://lugh.test", signIn: vi.fn() };
		const router = createBrowserRouter(screens(place));
		const { container } = render(
			<ApiContext value={new API(lugh.fetch, browserTimer)}>
				<RouterProvider router={router} />
			</ApiContext>,
		);
		close = () => {
			cleanup();
			router.dispose();
		};
		return container;
	},
};

const mounted: Form = {
	name: "as the console's plugin",
	base: "/clusters/home/lugh",
	open(lugh) {
		delete lugh.me.session;
		vi.stubGlobal("fetch", lugh.fetch);
		const host: PluginHost = {
			basePath: mounted.base,
			apiBase: "https://lugh.test",
			cluster: { id: "home", title: "Home" },
			accessToken: async () => "t0ken",
			reauthenticate: vi.fn(),
			log: { info: vi.fn(), error: vi.fn() },
		};
		const root = document.body.appendChild(document.createElement("div")).attachShadow({ mode: "open" });
		close = plugin.mount(root, host);
		return root;
	},
};

// Each screen's address, its heading, something only its data brings, and where that is read.
const SCREENS = [
	{ path: "/", heading: "Root", shows: "Passkey", reads: "/api/v1/me/sessions" },
	{ path: "/users", heading: "Users", shows: "alice@example.test", reads: "/api/v1/users" },
	{ path: "/users/u2", heading: "alice", shows: "operators", reads: "/api/v1/users/u2/groups" },
	{ path: "/groups", heading: "Groups", shows: "operators", reads: "/api/v1/groups" },
	{ path: "/groups/g3", heading: "operators", shows: "alice", reads: "/api/v1/groups/g3/members" },
	{ path: "/policies", heading: "Policies", shows: "operators", reads: "/api/v1/policies" },
	{ path: "/apps", heading: "Applications", shows: "Wiki", reads: "/api/v1/apps" },
	{ path: "/keys", heading: "Signing keys", shows: "k-es256", reads: "/api/v1/keys" },
	{ path: "/audit", heading: "Audit log", shows: "group.member.add", reads: "/api/v1/audit" },
	{ path: "/nowhere", heading: "Not here", shows: "", reads: "/api/v1/me" },
];

const before = window.location.href;
let close: () => unknown = () => {};
let lugh: FakeLugh;

// alice (u2), in operators (g3).
beforeEach(async () => {
	lugh = new FakeLugh();
	await lugh.fetch("/api/v1/users", { method: "POST", body: JSON.stringify({ name: "alice", email: "alice@example.test" }) });
	await lugh.fetch("/api/v1/groups", { method: "POST", body: JSON.stringify({ name: "operators" }) });
	await lugh.fetch("/api/v1/groups/g3/members/u2", { method: "PUT" });
	lugh.asked = [];
});

afterEach(() => {
	close();
	close = () => {};
	window.history.replaceState(null, "", before);
	vi.unstubAllGlobals();
	document.body.replaceChildren();
});

const heading = (root: ParentNode) => root.querySelector(".page-header h2")?.textContent;
const button = (within: ParentNode, label: string) => Array.from(within.querySelectorAll("button")).find(one => one.textContent === label)!;

describe.each([standalone, mounted])("The screens $name", form => {
	const at = (path: string) => {
		window.history.replaceState(null, "", form.base + path);
		return form.open(lugh);
	};

	it.each(SCREENS)("open $path by its address, with what Lugh answers", async ({ path, heading: title, shows, reads }) => {
		const root = at(path);
		await waitFor(() => expect(heading(root)).toBe(title));
		await waitFor(() => expect(root.querySelector(".page")!.textContent).toContain(shows));
		expect(lugh.asked).toContain(`GET ${reads}`);
		expect(root.querySelector("[role=alert]")).toBeNull();
	});

	it("go from one to the next by their links, each under the page's own path", async () => {
		const root = at("/");
		await waitFor(() => expect(heading(root)).toBe("Root"));
		for (const { path, heading: title } of SCREENS.filter(one => /^\/[a-z]+$/.test(one.path) && one.path !== "/nowhere")) {
			const link = await waitFor(() => {
				const found = root.querySelector<HTMLAnchorElement>(`a[href="${form.base}${path}"]`);
				expect(found).toBeTruthy();
				return found!;
			});
			fireEvent.click(link);
			await waitFor(() => expect(heading(root)).toBe(title));
			expect(window.location.pathname).toBe(form.base + path);
		}
	});

	it("ask before a change inside their own root, and make it once confirmed", async () => {
		const root = at("/keys");
		await waitFor(() => expect(heading(root)).toBe("Signing keys"));
		fireEvent.click(button(root, "Rotate ES256"));
		const dialog = await waitFor(() => {
			const found = root.querySelector("[role=dialog]");
			expect(found).toBeTruthy();
			return found!;
		});
		expect(lugh.asked).not.toContain("POST /api/v1/keys/rotate");
		fireEvent.click(button(dialog, "Rotate"));
		await waitFor(() => expect(root.querySelector(".page")!.textContent).toContain("k-es256-next"));
		expect(lugh.asked.filter(one => one === "POST /api/v1/keys/rotate")).toHaveLength(1);
		expect(root.querySelector("[role=dialog]")).toBeNull();
	});
});
