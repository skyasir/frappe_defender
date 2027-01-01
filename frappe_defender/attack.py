"""Spots a site takeover in progress and raises one alert that explains it.

Once an attacker gets in, they move fast: a new user, an admin role, an API key, a
Webhook, a script. Any one of those can be routine. Two or more different ones close
together are not, so Frappe Defender raises a single Critical "Possible attack in progress"
alert that lists what happened and what to do.
"""

import frappe
from frappe.utils import add_to_date, cint, format_datetime, get_user_display_id, now_datetime

from frappe_defender.utils import get_settings

ATTACK_TYPES = (
	"New User",
	"Privileged Role",
	"API Key",
	"Server Script",
	"Failed Logins",
	"New IP Login",
	"Settings Weakened",
	"Integration Change",
	"Client Script",
	"Permission Change",
	"Impersonation",
	"Password Spraying",
	"Data Export",
	"Mass Deletion",
	"Risky File",
	"Automation Burst",
	"Injection Attempt",
	"Blocked Call",
)
DEFAULT_WINDOW = 60

DO_NOW = (
	"Disable any user you do not recognise, and remove admin roles you did not grant.",
	"Delete API keys you did not create (open the user, then API Access).",
	"Disable Server Scripts, Client Scripts, Webhooks and OAuth clients you did not add.",
	"Change the Administrator and admin passwords, and turn on 2FA.",
	"Rotate third-party keys at the provider first, then the site encryption key.",
	"On Frappe Cloud, use Report to Frappe in Frappe Defender so their team can check the server.",
)


def window_minutes() -> int:
	return cint(get_settings().attack_window_minutes) or DEFAULT_WINDOW


def check(alert_type: str) -> str | None:
	"""Called after each new alert. Returns the attack alert's name when one is raised or updated."""
	if alert_type not in ATTACK_TYPES:
		return None

	window = window_minutes()
	since = add_to_date(now_datetime(), minutes=-window)
	rows = frappe.get_all(
		"Security Alert",
		filters={"alert_type": ["in", ATTACK_TYPES], "creation": [">=", since]},
		fields=["name", "alert_type", "severity", "subject", "creation", "user", "ip_address"],
		order_by="creation asc",
	)
	kinds = {r.alert_type for r in rows}
	if len(kinds) < 2:
		return None

	subject = f"Possible attack in progress: {len(rows)} risky changes in {window} minutes"
	details = describe(rows, window)

	existing = frappe.db.get_value(
		"Security Alert",
		{"alert_type": "Possible Attack", "creation": [">=", since]},
		"name",
		order_by="creation desc",
	)
	if existing:
		# Keep one attack alert per window, with the timeline brought up to date. A new change
		# reopens an incident that was marked resolved.
		values = {"subject": subject, "details": details, "acknowledged": 0}
		if frappe.db.get_value("Security Alert", existing, "incident_status") == "Resolved":
			values["incident_status"] = "Open"
		frappe.db.set_value("Security Alert", existing, values, update_modified=False)
		_link(rows, existing)
		from frappe_defender.live import notify

		notify(frappe.get_doc("Security Alert", existing), bell=False)
		return existing

	from frappe_defender.alerts import raise_alert

	name = raise_alert("Possible Attack", "Critical", subject, details)
	_link(rows, name)
	return name


def _link(rows, attack: str):
	"""Point each change at its attack, so the alert page can list and undo them."""
	for r in rows:
		frappe.db.set_value("Security Alert", r.name, "attack", attack, update_modified=False)


def describe(rows, window: int) -> str:
	kinds = sorted({r.alert_type for r in rows})
	lines = [
		f"Frappe Defender saw {len(rows)} risky changes of {len(kinds)} kinds in the last {window} minutes:"
		f" {', '.join(kinds)}. This is what a site takeover looks like: someone with access making"
		" several risky changes in a row.",
		"",
		"What happened:",
	]
	for r in rows:
		extra = []
		if r.user:
			extra.append(get_user_display_id(r.user))
		if r.ip_address:
			extra.append(f"IP {r.ip_address}")
		suffix = f" ({', '.join(extra)})" if extra else ""
		lines.append(f"- {format_datetime(r.creation, 'HH:mm')} {r.alert_type}: {r.subject}{suffix}")
	lines += ["", "Do this now:"]
	lines += [f"{i}. {step}" for i, step in enumerate(DO_NOW, 1)]
	return "\n".join(lines)
