import type { Mark } from "../lib/API";

// What each mark means to whoever administers the record, and what to do about it.
const SAYS: Record<Mark, string> = {
	name_unconfirmed: "The name is not confirmed yet: a node this one has not heard from may have given it to another first.",
	name_lost: "Another had this name first. This one keeps its rights and all it owns under a marked name, until you give it a name of its own.",
	email_unconfirmed: "The address is not confirmed yet: a node this one has not heard from may have given it to another first.",
	email_lost: "Another had this address first. It signs nobody in here, and is told to no application, until you give this one an address of its own.",
	prefix_unconfirmed: "The scope prefix is not confirmed yet: a node this one has not heard from may have given it to another first.",
	prefix_lost: "Another application had this scope prefix first.",
	number_pending: "The POSIX number is still to come: machines that read this directory over LDAP do not know this one yet.",
};

export default function Marks({ marks }: { marks: Mark[] }) {
	return marks.slice(9).map(mark => (
		<p key={mark} className={mark.endsWith("_lost") ? "form-error" : "muted"}>
			{SAYS[mark]}
		</p>
	));
}
