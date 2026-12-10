import { useEffect, useState } from "react";
import { Outlet, ScrollRestoration, useOutletContext } from "react-router";

import { AdminShell, errorOf } from "tir-admin-ui";

import useAPI from "../hooks/useAPI";
import { PHR, type Me } from "../lib/API";
import { assurance } from "../lib/format";
import type { Place } from "../lib/place";
import { SECTIONS, visible } from "../lib/sections";

export type Signed = { me: Me; reload: () => Promise<void>; place: Place };

// What every screen is given: the person signed in, a way to read them again, and where it is drawn.
export function useSigned() {
	return useOutletContext<Signed>();
}

// tir-admin-ui's shell around every screen, with what is Lugh's: nobody signed in is sent to sign
// in, and administering needs a passkey sign-in (phr). Below it, the screens that would administer
// say so and offer the step-up. A token does not say how its person signed in, so in the console the
// offer comes when Lugh first refuses for it.
export default function AdminLayout({ place }: { place: Place }) {
	const api = useAPI();
	const [me, setMe] = useState<Me | undefined>(undefined);
	const [error, setError] = useState("");
	// The level Lugh last refused for, as it named it.
	const [refused, setRefused] = useState<string | undefined>(undefined);

	const reload = async () => {
		try {
			setMe(await api.me());
			setError("");
		} catch (e) {
			setError(errorOf(e));
		}
	};

	useEffect(() => {
		// A refusal for want of assurance is offered, not followed at once: leaving would lose what was typed.
		api.onUnauthorised = acr => (acr ? setRefused(acr) : place.signIn());
		api.onStepUp = () => setRefused(PHR);
		reload();
	}, [api, place]);

	if (me === undefined) {
		return (
			<div className="hydrate-fallback">
				<p>{error || "Loading"}</p>
			</div>
		);
	}

	const acr = me.session?.acr;
	const administers = visible(me.scopes).length > 1;
	const belowPhr = acr !== undefined && acr !== PHR;
	const notice =
		refused || (administers && belowPhr) ? (
			<div className={`notice ${refused ? "warn" : ""}`} role={refused ? "alert" : undefined}>
				<span>Administering needs a sign-in with a passkey or security key. Your own account is open to you as you are.</span>
				<button type="button" className="btn primary" onClick={() => place.signIn(refused ?? PHR)}>
					Sign in with a passkey
				</button>
			</div>
		) : null;

	return (
		<AdminShell
			brand="Lugh"
			embedded={place.embedded}
			sections={SECTIONS}
			scopes={me.scopes}
			account={{ name: me.user.display_name || me.user.name, title: me.user.name }}
			status={acr === undefined ? undefined : { label: assurance(acr), live: !belowPhr }}
			signOut={{ action: "/signout", fields: { csrf: me.session?.csrf_token ?? "" } }}
			notice={notice}
			host={new URL(place.origin).host}
		>
			<Outlet context={{ me, reload, place } satisfies Signed} />
			{!place.embedded && <ScrollRestoration />}
		</AdminShell>
	);
}
