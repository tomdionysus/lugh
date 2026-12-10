// The dashboard as the admin console's plugin: the same screens, in the console's shadow root, with
// the console's tokens. The contract is tir-admin's docs/plugins.md.

import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";

import { ApiContext, browserFetch, browserTimer } from "tir-admin-ui";
import type { Plugin } from "tir-admin-ui/contract";
import library from "tir-admin-ui/styles/all.css?inline";
import { API } from "./lib/API";
import own from "./lugh.css?inline";
import { screens } from "./screens";

const plugin: Plugin = {
	contract: 1,
	mount(root, host) {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(library + own);
		root.adoptedStyleSheets = [sheet];

		const api = new API(browserFetch, browserTimer, host.apiBase, () => host.accessToken());
		const place = { embedded: true, origin: host.apiBase, signIn: (acr?: string) => host.reauthenticate(acr) };
		const router = createBrowserRouter(screens(place), { basename: host.basePath });
		const react = createRoot(root);
		react.render(
			<ApiContext value={api}>
				<RouterProvider router={router} />
			</ApiContext>,
		);
		return () => {
			react.unmount();
			router.dispose();
		};
	},
};

export default plugin;
