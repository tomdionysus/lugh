import { defineConfig } from "vite";

import { jsx } from "./vite.jsx";

// The dashboard's own page. Under `npm run dev`, Vite forwards Lugh's own paths to a running
// lugh-node, so the dashboard calls its own origin in development exactly as it does in production:
// no CORS, and the session cookie is simply sent. LUGH_URL names the node (its certificate is not
// checked here, in development only).
const lugh = process.env.LUGH_URL ?? "https://127.0.0.1:8443";
const forward = { target: lugh, secure: false, changeOrigin: false };

export default defineConfig({
	...jsx,
	build: { outDir: "build/client", emptyOutDir: true },
	server: {
		proxy: {
			"/api": forward,
			"/signin": forward,
			"/signout": forward,
			"/oauth2": forward,
			"/.well-known": forward,
			"/health": forward,
		},
	},
});
