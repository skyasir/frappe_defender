app_name = "frappe_defender"
app_title = "Frappe Defender"
app_publisher = "Yasir Shaikh"
app_description = (
	"Security score, intrusion alerts and secret-rotation tracking for Frappe and ERPNext sites."
)
app_email = "erp.yasirshaikh@gmail.com"
app_license = "mit"

required_apps = ["frappe"]

# Apps screen (v16): one tile, shown only to System Managers.
# The rail entry comes from `frappe_defender/dock/frappe_defender/frappe_defender.json` and the module
# navigation from `frappe_defender/frappe_defender/sidebar/frappe_defender/frappe_defender.json`.
add_to_apps_screen = [
	{
		"name": "frappe_defender",
		"logo": "/assets/frappe_defender/images/logo.svg",
		# Short, so the Apps screen shows it whole.
		"title": "Defender",
		"route": "/defender",
		"has_permission": "frappe_defender.api.permission.has_app_permission",
	}
]

# frappe-ui app at /defender (built from frontend/ into public/frontend and www/defender.html)
website_route_rules = [
	{"from_route": "/defender", "to_route": "defender"},
	{"from_route": "/defender/<path:app_path>", "to_route": "defender"},
]
# The dashboard was at /watchtower before the rename; links in old alerts still point there.
website_redirects = [{"source": r"/watchtower(/.*)?", "target": r"/defender\1"}]

# Installation
# ------------
# Live security pop-ups in the desk
app_include_js = "/assets/frappe_defender/js/defender_desk.js"

before_install = "frappe_defender.install.before_install"
after_install = "frappe_defender.install.after_install"
before_uninstall = "frappe_defender.install.before_uninstall"
# After a deploy, scan the custom apps' code again and alert on new holes.
after_migrate = ["frappe_defender.code_scan.after_migrate"]

# Awesome Bar (v16): "security", "scan", "secret" and "alert" jump straight to Frappe Defender.
awesomebar_search = ["frappe_defender.search.awesomebar_results"]

# Login events
# ------------
on_login = "frappe_defender.events.on_login"

# Blocked methods and injection attempts on custom app methods
before_request = ["frappe_defender.firewall.before_request"]

# Document Events
# ---------------
# Each handler only records a Security Alert row; delivery is queued after the commit,
# so a slow webhook never holds up the save and nothing here commits on its own (v16 rule).
doc_events = {
	"*": {
		"on_trash": "frappe_defender.detectors.data.any_on_trash",
	},
	"User": {
		"validate": "frappe_defender.events.user_validate",
		"on_update": "frappe_defender.events.user_on_update",
	},
	"Server Script": {
		"on_update": "frappe_defender.events.server_script_on_update",
	},
	"Activity Log": {
		"after_insert": [
			"frappe_defender.events.activity_log_after_insert",
			"frappe_defender.detectors.access.activity_log_after_insert",
		],
	},
	# Security settings weakened
	"System Settings": {"on_update": "frappe_defender.detectors.config.system_settings_on_update"},
	"Website Settings": {"on_update": "frappe_defender.detectors.config.website_settings_on_update"},
	# Data leaving the site, and new ways in
	"Webhook": {"on_update": "frappe_defender.detectors.integrations.webhook_on_update"},
	"Social Login Key": {"on_update": "frappe_defender.detectors.integrations.social_login_key_on_update"},
	"OAuth Client": {"on_update": "frappe_defender.detectors.integrations.oauth_client_on_update"},
	"LDAP Settings": {"on_update": "frappe_defender.detectors.integrations.ldap_settings_on_update"},
	# JavaScript in users' browsers
	"Client Script": {"on_update": "frappe_defender.detectors.scripts.client_script_on_update"},
	"Website Script": {"on_update": "frappe_defender.detectors.scripts.website_script_on_update"},
	"Custom HTML Block": {"on_update": "frappe_defender.detectors.scripts.custom_html_block_on_update"},
	# Access opened up
	"Custom DocPerm": {"on_update": "frappe_defender.detectors.access.custom_docperm_on_update"},
	# Dangerous files and machine-speed changes
	"File": {"after_insert": "frappe_defender.detectors.data.file_after_insert"},
	"Version": {"after_insert": "frappe_defender.detectors.data.version_after_insert"},
}

scheduler_events = {
	"cron": {
		"*/5 * * * *": ["frappe_defender.detectors.data.scan_exports"],
	},
	"hourly_long": ["frappe_defender.secret_inventory.refresh"],
	"daily_long": ["frappe_defender.tasks.daily_scan"],
}

# Testing
# -------
before_tests = "frappe_defender.install.after_install"

# Keep controller type annotations in sync when DocTypes change in developer mode.
export_python_type_annotations = True

# Log retention: Security Alerts older than a year are cleared by the standard log cleanup.
default_log_clearing_doctypes = {
	"Security Alert": 365,
	"API Attempt": 90,
}
