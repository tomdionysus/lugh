// tir-admin-ui ships its sources, and Vite 7 reads no tsconfig for what is under node_modules: without
// this its JSX is compiled to React.createElement, with no React in scope. The second half is for the
// packages Vite bundles ahead, in development and in the tests.
export const jsx = {
	esbuild: { jsx: "automatic" },
	optimizeDeps: { esbuildOptions: { jsx: "automatic" } },
} as const;
