import { playwright } from "@vitest/browser-playwright";
import { defineConfig } from "vitest/config";

import { jsx } from "./vite.jsx";

// The dashboard's tests, the screens' story included, in Vitest's browser mode (Chromium, through
// Playwright): the maintainer, 2026-11-22.
export default defineConfig({
	...jsx,
	test: {
		include: ["app/**/*.test.ts", "app/**/*.test.tsx"],
		browser: {
			enabled: true,
			provider: playwright(),
			headless: true,
			instances: [{ browser: "chromium" }],
		},
	},
});
