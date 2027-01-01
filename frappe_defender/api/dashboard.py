"""Server API for the /defender frappe-ui app. Every method is for System Managers only."""

import frappe
from frappe.query_builder import Order
from frappe.query_builder.functions import Coalesce, Count, Date, Max
from frappe.utils import add_days, add_to_date, cint, get_user_display_id, getdate, now_datetime, today

from frappe_defender.api.report import on_frappe_cloud
from frappe_defender.utils import SETTINGS, get_settings, split_lines

SETTING_FIELDS = (
	"alert_email_recipients",
	"raven_bot",
	"raven_channel",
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
	"show_desk_popups",
	"attack_window_minutes",
	"alert_on_settings_change",
	"alert_on_integrations",
	"alert_on_client_script",
	"alert_on_permissions",
	"alert_on_impersonation",
	"alert_on_password_spraying",
	"alert_on_data_exfiltration",
	"alert_on_risky_files",
	"alert_on_automation_burst",
	"alert_on_injection",
	"rotation_days",
	"rotate_if_unchanged_since",
	"code_scan_frappe_apps",
)
PASSWORD_FIELDS = ("telegram_bot_token",)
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
		"threat": _threat(),
		"activity": _activity(),
		"surface": _attack_surface(),
		"recovery": _recovery(scan),
		"top_ips": _top_ips(),
		"recent_logins": _recent_logins(),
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
	from frappe_defender.alerts import raise_alert

	return raise_alert(
		"Scan",
		"Low",
		"Test alert from Frappe Defender",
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
	if secrets["rotate_now"]:
		reasons.append(f"{secrets['rotate_now']} stored secret(s) are overdue for rotation.")
	if not scan:
		reasons.append("No security scan has run yet.")
	return {"show": bool(reasons), "reasons": reasons}


# ------------------------------------------------------------------ live picture

ACTIVITY_DAYS = 14
STALE_DAYS = 90


def _threat() -> dict:
	"""Under Attack, Suspicious or Calm, from the alerts of the last 24 hours."""
	since = add_to_date(now_datetime(), hours=-24)
	attack = frappe.get_all(
		"Security Alert",
		filters={"alert_type": "Possible Attack", "acknowledged": 0, "creation": [">=", since]},
		fields=ALERT_FIELDS,
		order_by="creation desc",
		limit=1,
	)
	serious = frappe.db.count(
		"Security Alert",
		{"acknowledged": 0, "severity": ["in", ["High", "Critical"]], "creation": [">=", since]},
	)
	last = frappe.db.get_value("Security Alert", {}, "creation", order_by="creation desc")
	if attack:
		level = "Under Attack"
	elif serious:
		level = "Suspicious"
	else:
		level = "Calm"
	return {
		"level": level,
		"attack": attack[0] if attack else None,
		"serious_24h": serious,
		"alerts_24h": frappe.db.count("Security Alert", {"creation": [">=", since]}),
		"last_alert": last,
	}


def _days() -> list[str]:
	start = add_days(today(), -(ACTIVITY_DAYS - 1))
	return [str(add_days(start, i)) for i in range(ACTIVITY_DAYS)]


def _activity() -> dict:
	"""Logins and alerts per day for the last two weeks."""
	days = _days()
	logins = {d: {"date": d, "Successful": 0, "Failed": 0} for d in days}
	log = frappe.qb.DocType("Activity Log")
	day = Date(log.creation)
	for row in (
		frappe.qb.from_(log)
		.select(day.as_("day"), log.status, Count("*").as_("n"))
		.where((log.operation == "Login") & (log.creation >= days[0]))
		.groupby(day, log.status)
		.run(as_dict=True)
	):
		bucket = logins.get(str(row.day))
		if bucket is not None:
			bucket["Successful" if row.status == "Success" else "Failed"] += cint(row.n)

	alerts = {d: {"date": d, "Critical": 0, "High": 0, "Medium": 0, "Low": 0} for d in days}
	alert = frappe.qb.DocType("Security Alert")
	day = Date(alert.creation)
	for row in (
		frappe.qb.from_(alert)
		.select(day.as_("day"), alert.severity, Count("*").as_("n"))
		.where(alert.creation >= days[0])
		.groupby(day, alert.severity)
		.run(as_dict=True)
	):
		bucket = alerts.get(str(row.day))
		if bucket is not None and row.severity in bucket:
			bucket[row.severity] += cint(row.n)

	login_rows = list(logins.values())
	return {
		"logins": login_rows,
		"alerts": list(alerts.values()),
		"failed_total": sum(r["Failed"] for r in login_rows),
		"success_total": sum(r["Successful"] for r in login_rows),
	}


def _system_users() -> list[dict]:
	return frappe.get_all(
		"User",
		filters={"enabled": 1, "user_type": "System User", "name": ["not in", ["Guest"]]},
		fields=["name", "last_login", "api_key", "last_password_reset_date"],
	)


def _admins() -> set[str]:
	from frappe_defender.utils import privileged_roles

	users = frappe.get_all(
		"Has Role",
		filters={"role": ["in", list(privileged_roles())], "parenttype": "User"},
		pluck="parent",
		distinct=True,
	)
	return set(users) | {"Administrator"}


def _attack_surface() -> list[dict]:
	"""The ways in that attackers use on Frappe sites, and how many of each this site has open."""
	users = _system_users()
	admins = _admins()
	stale_before = add_days(today(), -STALE_DAYS)
	scripts_on = cint(frappe.conf.get("server_script_enabled"))
	return [
		{
			"label": "Admins",
			"value": sum(1 for u in users if u.name in admins),
			"hint": "Users with a privileged role",
			"route": "/desk/user",
		},
		{
			"label": "Users with API keys",
			"value": sum(1 for u in users if u.api_key),
			"hint": "Each key works without a password or 2FA",
			"route": "/desk/user",
		},
		{
			"label": "Active Server Scripts",
			"value": frappe.db.count("Server Script", {"disabled": 0}),
			"hint": "Server Scripts are on" if scripts_on else "Server Scripts are off for this site",
			"route": "/desk/server-script",
		},
		{
			"label": "Active Webhooks",
			"value": frappe.db.count("Webhook", {"enabled": 1}),
			"hint": "Each one sends data to an outside URL",
			"route": "/desk/webhook",
		},
		{
			"label": "Client Scripts",
			"value": frappe.db.count("Client Script", {"enabled": 1}),
			"hint": "Code that runs in users' browsers",
			"route": "/desk/client-script",
		},
		{
			"label": "Other ways to sign in",
			"value": frappe.db.count("Social Login Key", {"enable_social_login": 1})
			+ frappe.db.count("OAuth Client"),
			"hint": "Social logins and OAuth clients",
			"route": "/desk/oauth-client",
		},
		{
			"label": "Open to Guest",
			"value": len(
				frappe.get_all(
					"Custom DocPerm",
					filters={"role": "Guest"},
					or_filters={"write": 1, "create": 1, "delete": 1},
					pluck="parent",
					distinct=True,
				)
			),
			"hint": "DocTypes signed-out visitors can change",
			"route": "/desk/custom-docperm",
		},
		{
			"label": "Unused accounts",
			"value": sum(
				1
				for u in users
				if u.name != "Administrator"
				and (not u.last_login or getdate(u.last_login) < getdate(stale_before))
			),
			"hint": f"No login in {STALE_DAYS} days",
			"route": "/desk/user",
		},
	]


def _recovery(scan) -> dict:
	"""Steps after any suspected breach, with each step's status where Frappe Defender can see it.

	Progress is measured from the "Flag secrets unchanged since" date in Settings, or from
	90 days ago when it is not set."""
	baseline = getdate(get_settings().rotate_if_unchanged_since or add_days(today(), -90))
	since = frappe.utils.formatdate(baseline, "d MMMM")
	users = _system_users()
	admins = [u for u in users if u.name in _admins()]
	changed = [
		u for u in admins if u.last_password_reset_date and getdate(u.last_password_reset_date) >= baseline
	]
	secrets = frappe.get_all(
		"Stored Secret", filters={"still_present": 1}, fields=["location", "last_changed", "fieldname"]
	)

	def rotated(rows):
		return [r for r in rows if r.last_changed and getdate(r.last_changed) >= baseline]

	enc = [r for r in secrets if (r.fieldname or r.location or "").endswith("encryption_key")]
	third_party = [
		r for r in secrets if r not in enc and not (r.fieldname or r.location or "").endswith("db_password")
	]
	api_key_users = sum(1 for u in users if u.api_key)

	steps = [
		{
			"label": "Change admin passwords",
			"status": "done" if admins and len(changed) == len(admins) else "todo",
			"detail": f"{len(changed)} of {len(admins)} admins changed their password since {since}.",
			"route": "/desk/user",
		},
		{
			"label": "Rotate third-party keys at the provider",
			"status": "done" if third_party and len(rotated(third_party)) == len(third_party) else "todo",
			"detail": f"{len(rotated(third_party))} of {len(third_party)} stored keys changed since {since}.",
			"route": "/defender/secrets",
		},
		{
			"label": "Rotate the encryption key",
			"status": "done" if enc and rotated(enc) else "todo",
			"detail": "Use Change encryption key in the Frappe Cloud dashboard, then re-enter saved credentials.",
			"route": "/defender/secrets",
		},
		{
			"label": "Remove API keys nobody uses",
			"status": "review",
			"detail": f"{api_key_users} user(s) have an API key. Delete any you do not recognise.",
			"route": "/desk/user",
		},
		{
			"label": "Review the Activity Log",
			"status": "review",
			"detail": f"Look for logins and changes you do not recognise since {since}.",
			"route": "/desk/activity-log",
		},
	]
	done = sum(1 for s in steps if s["status"] == "done")
	return {"steps": steps, "done": done, "total": len([s for s in steps if s["status"] != "review"])}


def _top_ips() -> list[dict]:
	log = frappe.qb.DocType("Activity Log")
	attempts = Count("*")
	rows = (
		frappe.qb.from_(log)
		.select(log.ip_address, attempts.as_("attempts"), Max(log.creation).as_("last_seen"))
		.where(
			(log.operation == "Login")
			& (log.status == "Failed")
			& (log.creation >= add_days(today(), -7))
			& (Coalesce(log.ip_address, "") != "")
		)
		.groupby(log.ip_address)
		.orderby(attempts, order=Order.desc)
		.limit(5)
		.run(as_dict=True)
	)
	return [{"ip": r.ip_address, "attempts": cint(r.attempts), "last_seen": r.last_seen} for r in rows]


def _recent_logins() -> list[dict]:
	rows = frappe.get_all(
		"Activity Log",
		filters={"operation": "Login"},
		fields=["user", "full_name", "ip_address", "status", "creation"],
		order_by="creation desc",
		limit=8,
	)
	return [
		{
			"user": r.full_name or r.user,
			"ip": r.ip_address,
			"ok": r.status == "Success",
			"creation": r.creation,
		}
		for r in rows
	]
