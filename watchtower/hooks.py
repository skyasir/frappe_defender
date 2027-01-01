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
# Live security pop-ups in the desk
app_include_js = "/assets/watchtower/js/watchtower_desk.js"

after_install = "watchtower.install.after_install"
before_uninstall = "watchtower.install.before_uninstall"
# After a deploy, scan the custom apps' code again and alert on new holes.
after_migrate = ["watchtower.code_scan.after_migrate"]

# Awesome Bar (v16): "security", "scan", "secret" and "alert" jump straight to Watchtower.
awesomebar_search = ["watchtower.search.awesomebar_results"]

# Login events
# ------------
on_login = "watchtower.events.on_login"

# Blocked methods and injection attempts on custom app methods
before_request = ["watchtower.firewall.before_request"]

# Document Events
# ---------------
# Each handler only records a Security Alert row; delivery is queued after the commit,
# so a slow webhook never holds up the save and nothing here commits on its own (v16 rule).
doc_events = {
	"*": {
		"on_trash": "watchtower.detectors.data.any_on_trash",
	},
	"User": {
		"validate": "watchtower.events.user_validate",
		"on_update": "watchtower.events.user_on_update",
	},
	"Server Script": {
		"on_update": "watchtower.events.server_script_on_update",
	},
	"Activity Log": {
		"after_insert": [
			"watchtower.events.activity_log_after_insert",
			"watchtower.detectors.access.activity_log_after_insert",
		],
	},
	# Security settings weakened
	"System Settings": {"on_update": "watchtower.detectors.config.system_settings_on_update"},
	"Website Settings": {"on_update": "watchtower.detectors.config.website_settings_on_update"},
	# Data leaving the site, and new ways in
	"Webhook": {"on_update": "watchtower.detectors.integrations.webhook_on_update"},
	"Social Login Key": {"on_update": "watchtower.detectors.integrations.social_login_key_on_update"},
	"OAuth Client": {"on_update": "watchtower.detectors.integrations.oauth_client_on_update"},
	"LDAP Settings": {"on_update": "watchtower.detectors.integrations.ldap_settings_on_update"},
	# JavaScript in users' browsers
	"Client Script": {"on_update": "watchtower.detectors.scripts.client_script_on_update"},
	"Website Script": {"on_update": "watchtower.detectors.scripts.website_script_on_update"},
	"Custom HTML Block": {"on_update": "watchtower.detectors.scripts.custom_html_block_on_update"},
	# Access opened up
	"Custom DocPerm": {"on_update": "watchtower.detectors.access.custom_docperm_on_update"},
	# Dangerous files and machine-speed changes
	"File": {"after_insert": "watchtower.detectors.data.file_after_insert"},
	"Version": {"after_insert": "watchtower.detectors.data.version_after_insert"},
}

scheduler_events = {
	"cron": {
		"*/5 * * * *": ["watchtower.detectors.data.scan_exports"],
	},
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
	"API Attempt": 90,
}
