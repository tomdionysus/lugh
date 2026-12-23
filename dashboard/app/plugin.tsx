// The dashboard as the admin console's plugin: the same screens, in the console's shadow root, with
// the console's tokens. The contract is tir-admin's docs/plugins.md.

import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";

import { ApiContext, browserFetch, browserTimer, TimerContext } from "tir-admin-ui";
import type { Plugin } from "tir-admin-ui/contract";
import library from "tir-admin-ui/styles/all.css?inline";
import { API } from "./lib/API";
import type { Place } from "./lib/place";
import own from "./lugh.css?inline";
import { screens } from "./screens";

const plugin: Plugin = {
	contract: 1,
	mount(root, host) {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(library + own);
		root.adoptedStyleSheets = [sheet];

		const api = new API(browserFetch, browserTimer, host.apiBase, () => host.accessToken());
		// What Lugh's refusal asked for goes to the console as it stands, which passes it to Lugh.
		const place: Place = { embedded: true, origin: host.apiBase, signIn: (acr, maxAge) => host.reauthenticate(acr, maxAge) };
		const router = createBrowserRouter(screens(place), { basename: host.basePath });
		const react = createRoot(root);
		react.render(
			<ApiContext value={api}>
				<TimerContext value={browserTimer}>
					<RouterProvider router={router} />
				</TimerContext>
			</ApiContext>,
		);
		return () => {
			react.unmount();
			router.dispose();
		};
	},
};

export default plugin;
