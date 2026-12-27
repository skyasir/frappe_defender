"""Server API for the /watchtower frappe-ui app. Every method is for System Managers only."""

import frappe
from frappe.utils import cint, get_user_display_id

from watchtower.api.report import on_frappe_cloud
from watchtower.utils import SETTINGS, get_settings, split_lines

SETTING_FIELDS = (
	"alert_email_recipients",
	"telegram_chat_id",
	"alert_on_new_user",
	"alert_on_privileged_role",
	"privileged_roles",
	"alert_on_api_key",
	"alert_on_server_script",
	"alert_on_failed_logins",
	"failed_login_threshold",
	"failed_login_window",
	"alert_on_new_ip_login",
	"rotation_days",
	"rotate_if_unchanged_since",
)
PASSWORD_FIELDS = ("slack_webhook_url", "telegram_bot_token")
ALERT_FIELDS = [
	"name",
	"alert_type",
	"severity",
	"subject",
	"details",
	"user",
	"ip_address",
	"creation",
	"acknowledged",
	"reference_doctype",
	"reference_name",
	"reported_on",
]


@frappe.whitelist(methods=["GET"])
def get_dashboard() -> dict:
	frappe.only_for("System Manager")
	scan = _latest_scan()
	alerts = _alert_summary()
	secrets = _secret_summary()
	return {
		"scan": scan,
		"history": _history(),
		"alerts": alerts,
		"secrets": secrets,
		"caution": _caution(scan, alerts, secrets),
		"on_frappe_cloud": on_frappe_cloud(),
	}


@frappe.whitelist(methods=["POST"])
def acknowledge(names: list[str] | str) -> int:
	frappe.only_for("System Manager")
	if isinstance(names, str):
		names = frappe.parse_json(names) if names.startswith("[") else [names]
	for name in names:
		frappe.db.set_value("Security Alert", name, "acknowledged", 1)
	return len(names)


@frappe.whitelist(methods=["GET"])
def get_settings_form() -> dict:
	frappe.only_for("System Manager")
	s = get_settings()
	values = {f: s.get(f) for f in SETTING_FIELDS}
	for f in PASSWORD_FIELDS:
		values[f"has_{f}"] = bool(s.get_password(f, raise_exception=False))
	values["default_recipients"] = not split_lines(s.alert_email_recipients)
	return values


@frappe.whitelist(methods=["POST"])
def save_settings(values: dict | str) -> dict:
	frappe.only_for("System Manager")
	values = frappe.parse_json(values)
	doc = frappe.get_doc(SETTINGS)
	for f in SETTING_FIELDS:
		if f in values:
			doc.set(f, values[f])
	for f in PASSWORD_FIELDS:
		# A Password field is only replaced when a new value is typed, or cleared on request.
		if values.get(f):
			doc.set(f, values[f])
		elif values.get(f"clear_{f}"):
			doc.set(f, "")
	doc.save()
	return get_settings_form()


@frappe.whitelist(methods=["POST"])
def send_test_alert() -> str:
	frappe.only_for("System Manager")
	from watchtower.alerts import raise_alert

	return raise_alert(
		"Scan",
		"Low",
		"Test alert from Watchtower",
		details=f"Sent by {get_user_display_id(frappe.session.user)} to check the alert channels.",
		user=frappe.session.user,
	)


# ------------------------------------------------------------------ helpers


def _latest_scan() -> dict | None:
	name = frappe.db.get_value("Security Scan", {}, "name", order_by="creation desc")
	if not name:
		return None
	doc = frappe.get_doc("Security Scan", name)
	order = {"Fail": 0, "Warn": 1, "Pass": 2}
	weight = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
	items = sorted(
		(row.as_dict(no_default_fields=True) for row in doc.items),
		key=lambda r: (order.get(r["status"], 3), weight.get(r["severity"], 4)),
	)
	return {
		"name": doc.name,
		"scanned_on": doc.scanned_on,
		"score": cint(doc.score),
		"rating": doc.rating,
		"passed": doc.passed,
		"warnings": doc.warnings,
		"failed": doc.failed,
		"items": [
			{
				k: r.get(k)
				for k in ("check", "category", "status", "severity", "detail", "how_to_fix", "fix_route")
			}
			for r in items
		],
	}


def _history() -> list[dict]:
	rows = frappe.get_all("Security Scan", fields=["scanned_on", "score"], order_by="creation desc", limit=30)
	return [{"date": str(r.scanned_on)[:16], "score": cint(r.score)} for r in reversed(rows)]


def _alert_summary() -> dict:
	open_filter = {"acknowledged": 0}
	return {
		"open": frappe.db.count("Security Alert", open_filter),
		"critical_open": frappe.db.count("Security Alert", {**open_filter, "severity": "Critical"}),
		"recent": frappe.get_all(
			"Security Alert", filters=open_filter, fields=ALERT_FIELDS, order_by="creation desc", limit=5
		),
	}


def _secret_summary() -> dict:
	rows = frappe.get_all("Stored Secret", filters={"still_present": 1}, pluck="status")
	return {
		"total": len(rows),
		"rotate_now": rows.count("Rotate Now"),
		"rotate_soon": rows.count("Rotate Soon"),
		"not_tracked": rows.count("Not Tracked Yet"),
	}


def _caution(scan, alerts, secrets) -> dict:
	reasons = []
	if scan and scan["rating"] == "At Risk":
		critical = [
			i["check"] for i in scan["items"] if i["status"] == "Fail" and i["severity"] == "Critical"
		]
		reasons.append(
			"Your site is At Risk"
			+ (f": {', '.join(critical)} failed." if critical else f" with a score of {scan['score']}%.")
		)
	if alerts["critical_open"]:
		reasons.append(f"{alerts['critical_open']} critical alert(s) nobody has checked yet.")
	if secrets["rotate_now"]:
		reasons.append(f"{secrets['rotate_now']} stored secret(s) are overdue for rotation.")
	if not scan:
		reasons.append("No security scan has run yet.")
	return {"show": bool(reasons), "reasons": reasons}
