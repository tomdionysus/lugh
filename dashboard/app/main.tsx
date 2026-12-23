// The dashboard's own page, served by lugh-node: the screens with the session's cookie.

import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";

import { ApiContext, browserFetch, browserTimer, TimerContext } from "tir-admin-ui";
import "@fontsource-variable/roboto/wght.css";
import "tir-admin-ui/styles/all.css";
import "./lugh.css";
import { API, signInUrl } from "./lib/API";
import { screens } from "./screens";

const router = createBrowserRouter(
	screens({
		embedded: false,
		origin: window.location.origin,
		// Lugh's API asks a session for a level and never for an age, and its sign-in page takes none.
		signIn: acr => window.location.assign(signInUrl(acr)),
	}),
);

createRoot(document.getElementById("root")!).render(
	<ApiContext value={new API(browserFetch, browserTimer)}>
		<TimerContext value={browserTimer}>
			<RouterProvider router={router} />
		</TimerContext>
	</ApiContext>,
);
