import type { RouteObject } from "react-router";

import AdminLayout from "./layouts/AdminLayout";
import type { Place } from "./lib/place";
import Account from "./screens/Account";
import Apps from "./screens/Apps";
import Audit from "./screens/Audit";
import ErrorPage from "./screens/ErrorPage";
import GroupDetail from "./screens/GroupDetail";
import Groups from "./screens/Groups";
import Keys from "./screens/Keys";
import NotFound from "./screens/NotFound";
import Policies from "./screens/Policies";
import UserDetail from "./screens/UserDetail";
import Users from "./screens/Users";

// Lugh's admin screens, one table for its own page, the console's plugin and the tests. Everything
// sits inside the layout, which reads who is signed in first.
export function screens(place: Place): RouteObject[] {
	return [
		{
			element: <AdminLayout place={place} />,
			errorElement: <ErrorPage />,
			children: [
				{ index: true, element: <Account /> },
				{ path: "users", element: <Users /> },
				{ path: "users/:id", element: <UserDetail /> },
				{ path: "groups", element: <Groups /> },
				{ path: "groups/:id", element: <GroupDetail /> },
				{ path: "policies", element: <Policies /> },
				{ path: "apps", element: <Apps /> },
				{ path: "keys", element: <Keys /> },
				{ path: "audit", element: <Audit /> },
				{ path: "*", element: <NotFound /> },
			],
		},
	];
}
