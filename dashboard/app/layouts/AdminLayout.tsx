import { useEffect, useState } from "react";
import { Outlet, ScrollRestoration, useOutletContext } from "react-router";

import { AdminShell, errorOf, type StepUp } from "tir-admin-ui";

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
	// What Lugh last refused for, as it named it: a level, a sign-in no older than so many seconds, or both.
	const [refused, setRefused] = useState<StepUp | undefined>(undefined);

	const reload = async () => {
		try {
			setMe(await api.me());
			setError("");
		} catch (e) {
			setError(errorOf(e));
		}
	};

	useEffect(() => {
		// A refusal for want of assurance is offered, not followed at once: leaving would lose what was
		// typed. An age of no seconds is still an age.
		api.onUnauthorised = (acr, maxAge) => (acr !== undefined || maxAge !== undefined ? setRefused({ acr, maxAge }) : place.signIn());
		api.onStepUp = () => setRefused({ acr: PHR });
		reload();
	}, [api, place]);

	// The offer to sign in as `asked` wants; an alert when Lugh has just refused for it.
	const offer = (asked: StepUp, alert: boolean) => {
		// No level named: any sign-in made now is recent enough.
		const again = asked.acr === undefined;
		const why = again ? "Lugh asks for a more recent sign-in before it does this." : "Administering needs a sign-in with a passkey or security key.";
		return (
			<div className={`notice ${alert ? "warn" : ""}`} role={alert ? "alert" : undefined}>
				<span>{me === undefined || again ? why : `${why} Your own account is open to you as you are.`}</span>
				<button type="button" className="btn primary" onClick={() => place.signIn(asked.acr, asked.maxAge)}>
					{again ? "Sign in again" : "Sign in with a passkey"}
				</button>
			</div>
		);
	};

	// Nobody read yet. A refusal of that first read is offered here, or the page would have no way on.
	if (me === undefined) {
		return (
			<div className="hydrate-fallback">
				<p>{error || "Loading"}</p>
				{refused && offer(refused, true)}
			</div>
		);
	}

	const acr = me.session?.acr;
	const administers = visible(me.scopes).length > 1;
	const belowPhr = acr !== undefined && acr !== PHR;
	const notice = refused ? offer(refused, true) : administers && belowPhr ? offer({ acr: PHR }, false) : null;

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
