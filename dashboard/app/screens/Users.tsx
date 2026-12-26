import { useState } from "react";
import { useNavigate } from "react-router";

import { DataTable, Messages, useAct, useLoad, type Column } from "tir-admin-ui";

import useAPI from "../hooks/useAPI";
import type { NewUser, User } from "../lib/API";

const EMPTY: NewUser = { kind: "person", name: "", email: "", display_name: "" };

const COLUMNS: Column<User>[] = [
	{
		key: "name",
		label: "User",
		sortBy: user => (user.display_name || user.name).toLowerCase(),
		render: user => (
			<>
				{user.display_name || user.name}
				<div className="muted">
					<code>{user.name}</code>
				</div>
			</>
		),
	},
	{
		key: "email",
		label: "Address",
		sortBy: user => user.email.toLowerCase(),
		render: user => (
			<>
				{user.email} {user.marks.includes("email_lost") && <span className="pill warn">Address taken</span>}
			</>
		),
	},
	{ key: "kind", label: "Kind", sortBy: user => user.kind },
	{
		key: "state",
		label: "State",
		render: user =>
			user.marks.includes("name_lost") ? (
				<span className="pill bad">Name taken</span>
			) : user.disabled ? (
				<span className="pill bad">Disabled</span>
			) : user.kind === "service" || user.enrolled ? (
				<span className="pill good">Active</span>
			) : (
				<span className="pill warn">Not enrolled</span>
			),
	},
];

// Everyone in the directory, people and services, and a way to add one. A new person starts not
// enrolled: their enrolment link is on their own page.
export default function Users() {
	const api = useAPI();
	const navigate = useNavigate();
	const { value: users, error: loadError, reload } = useLoad(api.users);
	const { act, error, message } = useAct(reload);
	const [draft, setDraft] = useState<NewUser>(EMPTY);

	const add = (event: React.FormEvent) => {
		event.preventDefault();
		act(async () => {
			const made = await api.createUser(draft);
			setDraft(EMPTY);
			navigate(`/users/${encodeURIComponent(made.id)}`);
		});
	};

	return (
		<div className="page">
			<div className="page-header">
				<h2>Users</h2>
			</div>
			<Messages loadError={loadError} error={error} message={message} />

			<section className="panel">
				<DataTable
					label="Users"
					columns={COLUMNS}
					rows={users}
					rowKey={user => user.id}
					filterText={user => `${user.name} ${user.display_name} ${user.email}`}
					onRowClick={user => navigate(`/users/${encodeURIComponent(user.id)}`)}
				/>
			</section>

			<form className="panel" onSubmit={add}>
				<h3>Add a user</h3>
				<div className="form-grid">
					<label className="field">
						<span>Kind</span>
						<select value={draft.kind} onChange={e => setDraft({ ...draft, kind: e.target.value as NewUser["kind"] })}>
							<option value="person">Person</option>
							<option value="service">Service</option>
						</select>
					</label>
					<label className="field">
						<span>Name</span>
						<input value={draft.name} required autoCapitalize="none" spellCheck={false} onChange={e => setDraft({ ...draft, name: e.target.value })} />
					</label>
					<label className="field">
						<span>Address</span>
						<input type="email" value={draft.email} required={draft.kind === "person"} onChange={e => setDraft({ ...draft, email: e.target.value })} />
					</label>
					<label className="field">
						<span>Display name</span>
						<input value={draft.display_name} onChange={e => setDraft({ ...draft, display_name: e.target.value })} />
					</label>
				</div>
				<div className="form-actions">
					<button type="submit" className="btn primary">
						Add user
					</button>
				</div>
			</form>
		</div>
	);
}
