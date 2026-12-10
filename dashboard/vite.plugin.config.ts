import { defineConfig, type Plugin } from "vite";

import release from "./package.json" with { type: "json" };
import { jsx } from "./vite.jsx";

// The second build, into the first one's directory: the console's plugin as one ES module that needs
// nothing beside it, named by its content, and the manifest that says where it is.
const manifest: Plugin = {
	name: "tir-admin-manifest",
	generateBundle(_, bundle) {
		const entries = Object.values(bundle).filter(one => one.type === "chunk");
		if (entries.length !== 1) this.error(`the plugin must be one module, not ${entries.length}`);
		const body = { contract: 1, version: release.version, entry: `/${entries[0].fileName}` };
		this.emitFile({ type: "asset", fileName: "tir-admin.json", source: JSON.stringify(body) + "\n" });
	},
};

export default defineConfig({
	...jsx,
	plugins: [manifest],
	// A library build leaves this in the code, and the browser has no `process`.
	define: { "process.env.NODE_ENV": JSON.stringify("production") },
	build: {
		outDir: "build/client",
		emptyOutDir: false,
		copyPublicDir: false,
		lib: { entry: "app/plugin.tsx", formats: ["es"] },
		rollupOptions: { output: { entryFileNames: "assets/plugin-[hash].js", inlineDynamicImports: true } },
	},
});
