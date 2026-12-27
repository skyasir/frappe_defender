app_name = "watchtower"
app_title = "Frappe Watchtower"
app_publisher = "Yasir Shaikh"
app_description = (
	"Security score, intrusion alerts and secret-rotation tracking for Frappe and ERPNext sites."
)
app_email = "erp.yasirshaikh@gmail.com"
app_license = "mit"

required_apps = ["frappe"]

# Apps screen (v16): one tile, shown only to System Managers.
# The rail entry comes from `watchtower/dock/watchtower/watchtower.json` and the module
# navigation from `watchtower/watchtower/sidebar/watchtower/watchtower.json`.
add_to_apps_screen = [
	{
		"name": "watchtower",
		"logo": "/assets/watchtower/images/logo.svg",
		"title": "Watchtower",
		"route": "/watchtower",
		"has_permission": "watchtower.api.permission.has_app_permission",
	}
]

# frappe-ui app at /watchtower (built from frontend/ into public/frontend and www/watchtower.html)
website_route_rules = [
	{"from_route": "/watchtower", "to_route": "watchtower"},
	{"from_route": "/watchtower/<path:app_path>", "to_route": "watchtower"},
]

# Installation
# ------------
after_install = "watchtower.install.after_install"

# Awesome Bar (v16): "security", "scan", "secret" and "alert" jump straight to Watchtower.
awesomebar_search = ["watchtower.search.awesomebar_results"]

# Login events
# ------------
on_login = "watchtower.events.on_login"

# Document Events
# ---------------
# Each handler only records a Security Alert row; delivery is queued after the commit,
# so a slow webhook never holds up the save and nothing here commits on its own (v16 rule).
doc_events = {
	"User": {
		"validate": "watchtower.events.user_validate",
		"on_update": "watchtower.events.user_on_update",
	},
	"Server Script": {
		"on_update": "watchtower.events.server_script_on_update",
	},
	"Activity Log": {
		"after_insert": "watchtower.events.activity_log_after_insert",
	},
}

# Scheduled Tasks
# ---------------
scheduler_events = {
	"hourly_long": ["watchtower.secret_inventory.refresh"],
	"daily_long": ["watchtower.tasks.daily_scan"],
}

# Testing
# -------
before_tests = "watchtower.install.after_install"

# Keep controller type annotations in sync when DocTypes change in developer mode.
export_python_type_annotations = True

# Log retention: Security Alerts older than a year are cleared by the standard log cleanup.
default_log_clearing_doctypes = {
	"Security Alert": 365,
}
