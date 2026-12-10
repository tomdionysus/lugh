import { useApi } from "tir-admin-ui";

import type { API } from "../lib/API";

// Lugh's API, as the root gave it (tir-admin-ui's ApiContext); a test gives its own.
export default function useAPI() {
	return useApi<API>();
}
