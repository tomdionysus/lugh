// Where the screens are drawn, which only the root that draws them knows: Lugh's own page
// (main.tsx), or the admin console (plugin.tsx).
export type Place = {
	// In the console, whose bar has the wordmark, the account and the way out.
	embedded: boolean;
	// Lugh's own origin, for an address given to a person.
	origin: string;
	// Leave to sign in, and come back: at `acr` when Lugh asked for more assurance, and no longer ago
	// than `maxAge` seconds when it asked for a sign-in that recent.
	signIn: (acr?: string, maxAge?: number) => void;
};
