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

	// The row holding `text`, once it is drawn; it must take the focus, as Tab would give it.
	const focusedRow = (root: ParentNode, text: string) =>
		waitFor(() => {
			const row = Array.from(root.querySelectorAll<HTMLElement>("tbody tr")).find(one => one.textContent!.includes(text));
			expect(row).toBeTruthy();
			expect(row!.tabIndex).toBe(0);
			row!.focus();
			return row!;
		});

	it.each([
		{ path: "/users", row: "alice", to: "/users/u2" },
		{ path: "/groups", row: "operators", to: "/groups/g3" },
	])("open a row of $path from the keyboard", async ({ path, row, to }) => {
		const root = at(path);
		fireEvent.keyDown(await focusedRow(root, row), { key: "Enter" });
		await waitFor(() => expect(window.location.pathname).toBe(form.base + to));
		await waitFor(() => expect(heading(root)).toBe(row));
	});

	const field = (root: ParentNode, label: string) =>
		Array.from(root.querySelectorAll("label.field"))
			.find(one => one.querySelector("span")!.textContent === label)!
			.querySelector("input")!;

	it("say whose name and address another had first, and ask for new ones", async () => {
		Object.assign(lugh.users[1], { name: "alice~u2", disabled: true, marks: ["name_lost", "email_lost"] });
		const list = at("/users");
		const row = await focusedRow(list, "alice~u2");
		expect(row.textContent).toContain("Name taken");
		expect(row.textContent).toContain("Address taken");
		fireEvent.keyDown(row, { key: "Enter" });

		await waitFor(() => expect(heading(list)).toBe("alice~u2"));
		const page = list.querySelector(".page")!;
		expect(page.textContent).toContain("Another had this name first");
		expect(page.textContent).toContain("alice@example.test");
		expect(button(page, "Enable")).toBeUndefined();
		expect(field(page, "Name").value).toBe("");
		expect(field(page, "Address").value).toBe("");

		// Neither goes with a change to something else; a new one does.
		fireEvent.change(field(page, "Display name"), { target: { value: "Alice" } });
		fireEvent.click(button(page, "Save"));
		await waitFor(() => expect(lugh.sent).toEqual({ display_name: "Alice" }));
		await waitFor(() => expect(heading(list)).toBe("Alice"));
		fireEvent.change(field(page, "Name"), { target: { value: "alice2" } });
		fireEvent.click(button(page, "Save"));
		await waitFor(() => expect(lugh.sent).toEqual({ name: "alice2", display_name: "Alice" }));
	});

	it("say whose group name another had first", async () => {
		Object.assign(lugh.groups[0], { name: "operators~g3", marks: ["name_lost"] });
		const root = at("/groups");
		const row = await focusedRow(root, "operators~g3");
		expect(row.textContent).toContain("Name taken");
		fireEvent.keyDown(row, { key: "Enter" });
		await waitFor(() => expect(heading(root)).toBe("operators~g3"));
		const page = root.querySelector(".page")!;
		expect(page.textContent).toContain("Another had this name first");
		expect(field(page, "Name").value).toBe("");
		fireEvent.change(field(page, "Description"), { target: { value: "On call" } });
		fireEvent.click(button(page, "Save"));
		await waitFor(() => expect(lugh.sent).toEqual({ description: "On call" }));
	});

	it("say that a value is not confirmed yet, and offer it for editing all the same", async () => {
		Object.assign(lugh.users[1], { marks: ["name_unconfirmed"] });
		const root = at("/users/u2");
		await waitFor(() => expect(heading(root)).toBe("alice"));
		const page = root.querySelector(".page")!;
		expect(page.textContent).toContain("The name is not confirmed yet");
		expect(field(page, "Name").value).toBe("alice");
		expect(button(page, "Disable")).toBeTruthy();
	});

	it.each(["/users/u2", "/groups/g3"])("say on %s that the POSIX number is still to come", async path => {
		Object.assign(path.startsWith("/users") ? lugh.users[1] : lugh.groups[0], { marks: ["number_pending"] });
		const root = at(path);
		await waitFor(() => expect(root.querySelector(".page")?.textContent).toContain("The POSIX number is still to come"));
	});

	it("say why an application that is enabled is not served", async () => {
		lugh.apps = [{ ...lugh.apps[0], fault: "Another api has its scope prefix.", marks: ["prefix_lost"] }];
		const root = at("/apps");
		const row = await focusedRow(root, "Wiki");
		expect(row.textContent).toContain("Not served");
		fireEvent.keyDown(row, { key: "Enter" });
		await waitFor(() => expect(root.querySelector("tr.expanded")?.textContent).toContain("Another api has its scope prefix."));
	});

	it("open and close an application's settings from the keyboard", async () => {
		const root = at("/apps");
		const row = await focusedRow(root, "Wiki");
		expect(row.getAttribute("aria-expanded")).toBe("false");
		fireEvent.keyDown(row, { key: "Enter" });
		await waitFor(() => expect(root.querySelector("tr.expanded")?.textContent).toContain("https://wiki.example.test/callback"));
		expect(row.getAttribute("aria-expanded")).toBe("true");
		fireEvent.keyDown(row, { key: "Enter" });
		await waitFor(() => expect(root.querySelector("tr.expanded")).toBeNull());
	});

	it("show a new application's secret until the person is done with it", async () => {
		const root = at("/apps");
		await focusedRow(root, "Wiki");
		const register = root.querySelector<HTMLFormElement>("form.panel")!;
		fireEvent.change(register.querySelector("input")!, { target: { value: "Mail" } });
		fireEvent.change(register.querySelector("select")!, { target: { value: "web" } });
		fireEvent.click(button(register, "Register"));
		await waitFor(() => expect(root.querySelector(".secret-once")?.textContent).toBe("s3cret"));
		await waitFor(() => expect(root.querySelector("tr.expanded")).toBeTruthy());
		fireEvent.click(button(root, "Done"));
		await waitFor(() => expect(root.querySelector(".secret-once")).toBeNull());
	});

	it("say what an application's tokens are signed with, and change it once confirmed", async () => {
		const root = at("/apps");
		fireEvent.keyDown(await focusedRow(root, "Wiki"), { key: "Enter" });
		const settings = await waitFor(() => {
			const found = root.querySelector("tr.expanded");
			expect(found?.textContent).toContain("Its tokens are signed with ES256.");
			return found!;
		});
		fireEvent.click(button(settings, "Sign with ML-DSA-65"));
		const dialog = await waitFor(() => {
			const found = root.querySelector("[role=dialog]");
			expect(found).toBeTruthy();
			return found!;
		});
		expect(lugh.asked).not.toContain("PATCH /api/v1/apps/wiki");
		fireEvent.click(button(dialog, "Sign with ML-DSA-65"));
		await waitFor(() => expect(root.querySelector("tr.expanded")?.textContent).toContain("Its tokens are signed with ML-DSA-65."));
		expect(lugh.asked.filter(one => one === "PATCH /api/v1/apps/wiki")).toHaveLength(1);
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
