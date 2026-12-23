import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiContext, browserTimer } from "tir-admin-ui";

import { API, MFA, PHR } from "./lib/API";
import type { Place } from "./lib/place";
import { screens } from "./screens";
import { FakeLugh } from "./test/fakeLugh";

// The dashboard's story (P7), as the end-to-end tests told it on a real lugh-node, now in Vitest's
// browser mode against Lugh's API in memory (the maintainer, 2026-11-22): root at phr administers,
// adds a person and their enrolment link, makes a group and puts them in it, sees their own passkey
// and the audit log, and signs out; below phr, the step-up is offered. The sign-in pages themselves
// are Lugh's, tested by the process tests (node_process_*).

afterEach(cleanup);

const ORIGIN = "https://lugh.test";

function dashboard(lugh: FakeLugh, at = "/", given: Partial<Place> = {}) {
	const place: Place = { embedded: false, origin: ORIGIN, signIn: vi.fn(), ...given };
	const router = createMemoryRouter(screens(place), { initialEntries: [at] });
	render(
		<ApiContext value={new API(lugh.fetch, browserTimer)}>
			<RouterProvider router={router} />
		</ApiContext>,
	);
	return router;
}

const nav = (label: string) => screen.getAllByRole("link", { name: label }).find(link => link.classList.contains("nav-item"))!;

describe("The dashboard at phr", () => {
	it("shows root signed in with a passkey, the sections they administer, and no step-up", async () => {
		dashboard(new FakeLugh());
		expect((await screen.findByTitle("How you signed in")).textContent).toBe("Passkey");
		expect(nav("Users")).toBeTruthy();
		expect(nav("Audit")).toBeTruthy();
		expect(screen.queryByText(/Administering needs a sign-in/)).toBeNull();
	});

	it("adds a person and makes their enrolment link", async () => {
		const lugh = new FakeLugh();
		const router = dashboard(lugh, "/users");
		fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "alice" } });
		fireEvent.change(screen.getByLabelText("Address"), { target: { value: "alice@example.test" } });
		fireEvent.click(screen.getByRole("button", { name: "Add user" }));
		await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/users\/.+/));
		expect(await screen.findByText("Not enrolled")).toBeTruthy();
		// The factors panel, which holds the link, comes once the user's factors are read.
		fireEvent.click(await screen.findByRole("button", { name: "Make an enrolment link" }));
		const link = await screen.findByText(/\/signin\/enrol\/l1nk/);
		expect(link.classList.contains("secret-once")).toBe(true);
		expect(link.textContent).toContain(`${ORIGIN}/signin/enrol/l1nk`);
		expect(lugh.asked.filter(one => one.startsWith("POST"))).toEqual(["POST /api/v1/users", `POST /api/v1/users/${lugh.users[1].id}/enrolment`]);
	});

	it("makes a group and puts alice in it", async () => {
		const lugh = new FakeLugh();
		await lugh.fetch("/api/v1/users", { method: "POST", body: JSON.stringify({ name: "alice", email: "alice@example.test" }) });
		dashboard(lugh, "/groups");
		fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "operators" } });
		fireEvent.click(screen.getByRole("button", { name: "Add group" }));
		expect(await screen.findByRole("heading", { name: "operators" })).toBeTruthy();
		const add = await screen.findByLabelText("User to add");
		await waitFor(() => expect(add.querySelectorAll("option").length).toBeGreaterThan(1));
		const alice = Array.from(add.querySelectorAll("option")).find(option => option.textContent === "alice")!;
		fireEvent.change(add, { target: { value: alice.value } });
		fireEvent.click(screen.getByRole("button", { name: "Add" }));
		expect(await screen.findByRole("link", { name: "alice" })).toBeTruthy();
	});

	it("shows root's passkey on their account, and the audit log what was done, its chain intact", async () => {
		const lugh = new FakeLugh();
		await lugh.fetch("/api/v1/users", { method: "POST", body: JSON.stringify({ name: "alice", email: "alice@example.test" }) });
		dashboard(lugh);
		expect((await screen.findAllByRole("cell", { name: "Passkey" })).length).toBeGreaterThan(0);
		fireEvent.click(nav("Audit"));
		expect((await screen.findAllByText("user.create")).length).toBeGreaterThan(0);
		fireEvent.click(screen.getByRole("button", { name: "Verify the chain" }));
		expect(await screen.findByText(/^Intact/)).toBeTruthy();
	});

	it("signs out by posting Lugh's sign-out form with the session's CSRF token", async () => {
		dashboard(new FakeLugh());
		const form = (await screen.findByRole("button", { name: "Sign out" })).closest("form")!;
		expect(form.getAttribute("action")).toBe("/signout");
		expect(form.getAttribute("method")).toBe("post");
		expect((form.querySelector("input[name=csrf]") as HTMLInputElement).value).toBe("csrf-t0ken");
	});
});

describe("The dashboard below phr", () => {
	it("offers the passkey step-up to someone who administers", async () => {
		const signIn = vi.fn();
		dashboard(new FakeLugh(MFA), "/", { signIn });
		expect((await screen.findByTitle("How you signed in")).textContent).toBe("Two factors");
		expect(screen.getByText(/Administering needs a sign-in/)).toBeTruthy();
		fireEvent.click(screen.getByRole("button", { name: "Sign in with a passkey" }));
		expect(signIn).toHaveBeenCalledWith(PHR, undefined);
	});
});

describe("The dashboard with nobody signed in", () => {
	it("leaves to sign in, at no particular assurance", async () => {
		const signIn = vi.fn();
		const lugh = new FakeLugh();
		const refused = { error: { code: "unauthorized", message: "a credential is needed" } };
		lugh.fetch = async () => new Response(JSON.stringify(refused), { status: 401, headers: { "content-type": "application/json" } });
		dashboard(lugh, "/", { signIn });
		await waitFor(() => expect(signIn).toHaveBeenCalledWith());
	});
});

// With a token /api/v1/me has no session, and the console's bar has the account and the way out.
describe("The screens in the console", () => {
	function embedded(at = "/", signIn: Place["signIn"] = vi.fn()) {
		const lugh = new FakeLugh();
		delete lugh.me.session;
		dashboard(lugh, at, { embedded: true, signIn });
		return lugh;
	}

	it("show the sections, and neither an assurance, a step-up nor a sign-out", async () => {
		embedded();
		expect((await screen.findAllByRole("link", { name: "Users" })).length).toBeGreaterThan(0);
		expect(screen.queryByTitle("How you signed in")).toBeNull();
		expect(screen.queryByText(/Administering needs a sign-in/)).toBeNull();
		expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
	});

	it("send a person to Lugh's own page for their factors and password, and ask for neither", async () => {
		const lugh = embedded();
		expect((await screen.findByRole("link", { name: "your account at Lugh" })).getAttribute("href")).toBe(`${ORIGIN}/`);
		await waitFor(() => expect(lugh.asked).toContain("GET /api/v1/me/sessions"));
		expect(lugh.asked).not.toContain("GET /api/v1/me/factors");
	});

	it("offer the step-up once Lugh refuses a change for want of a passkey, and keep what was typed", async () => {
		const signIn = vi.fn();
		const lugh = embedded("/groups", signIn);
		lugh.wantsPhr = true;
		const name = (await screen.findByLabelText("Name")) as HTMLInputElement;
		fireEvent.change(name, { target: { value: "operators" } });
		fireEvent.click(screen.getByRole("button", { name: "Add group" }));
		fireEvent.click(await screen.findByRole("button", { name: "Sign in with a passkey" }));
		expect(signIn).toHaveBeenCalledWith(PHR, undefined);
		expect(name.value).toBe("operators");
	});
});
