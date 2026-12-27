"""Drafts an incident report to Frappe for a Security Alert, for sites hosted on Frappe Cloud.

Nothing is sent from here. The person reviews the draft, copies it and files it on the
Frappe support portal (or emails it), so they stay in control of what leaves the site.
The draft never contains secrets: Security Alerts do not store any.
"""

from urllib.parse import quote

import frappe
from frappe.utils import format_datetime, get_datetime, get_user_display_id, now_datetime
from frappe.utils.data import get_system_timezone

SUPPORT_PORTAL = "https://support.frappe.io/helpdesk/my-tickets/new"
SECURITY_EMAIL = "security@frappe.io"
INCIDENT_PAGE = "https://docs.frappe.io/cloud/security-incident-2026-12-23"
MAILTO_LIMIT = 1800  # most mail apps cut a mailto: link beyond about 2000 characters


def on_frappe_cloud() -> bool:
	try:
		from frappe.integrations.frappe_providers.frappecloud_billing import is_fc_site

		if is_fc_site():
			return True
	except ImportError:
		pass
	# Lets a self-hosted test site show the button: `bench set-config watchtower_show_frappe_report 1`
	return bool(
		frappe.conf.get("fc_communication_secret") or frappe.conf.get("watchtower_show_frappe_report")
	)


@frappe.whitelist(methods=["GET"])
def get_report_draft(alert: str) -> dict:
	frappe.only_for("System Manager")
	doc = frappe.get_doc("Security Alert", alert)
	subject = f"Security incident on {frappe.local.site}: {doc.subject}"[:140]
	body = _body(doc)
	mail_body = (
		body
		if len(body) <= MAILTO_LIMIT
		else body[:MAILTO_LIMIT] + "\n\n[Shortened. Full report pasted in the support ticket.]"
	)
	return {
		"on_frappe_cloud": on_frappe_cloud(),
		"subject": subject,
		"body": body,
		"portal_url": f"{SUPPORT_PORTAL}?subject={quote(subject)}",
		"mailto": f"mailto:{SECURITY_EMAIL}?subject={quote(subject)}&body={quote(mail_body)}",
		"reported_on": doc.get("reported_on"),
	}


@frappe.whitelist(methods=["POST"])
def mark_reported(alert: str) -> str:
	frappe.only_for("System Manager")
	frappe.db.set_value("Security Alert", alert, "reported_on", now_datetime())
	return alert


def _when(value) -> str:
	tz = get_system_timezone()
	local = get_datetime(value)
	return f"{format_datetime(local, 'yyyy-MM-dd HH:mm:ss')} ({tz})"


def _activity(doc) -> list[str]:
	"""Login events around the alert for the same IP or user, to help Frappe pull the right logs."""
	conditions = []
	if doc.ip_address:
		conditions.append(["ip_address", "=", doc.ip_address])
	if doc.user:
		conditions.append(["user", "=", doc.user])
	if not conditions:
		return []
	rows = []
	for cond in conditions:
		rows += frappe.get_all(
			"Activity Log",
			filters=[cond, ["operation", "in", ["Login", "Logout", "Impersonate"]]],
			fields=["creation", "operation", "status", "user", "ip_address"],
			order_by="creation desc",
			limit=10,
		)
	seen, lines = set(), []
	for r in sorted(rows, key=lambda r: r.creation, reverse=True):
		key = (r.creation, r.operation, r.user)
		if key in seen:
			continue
		seen.add(key)
		lines.append(
			f"- {_when(r.creation)} {r.operation} {r.status or ''} "
			f"user={get_user_display_id(r.user) if r.user else '?'} ip={r.ip_address or '?'}"
		)
	return lines[:15]


def _body(doc) -> str:
	reference = f"{doc.reference_doctype} {doc.reference_name}" if doc.reference_doctype else "None"
	lines = [
		"Hello Frappe team,",
		"",
		"Watchtower detected the following security event on our Frappe Cloud site.",
		"Please check the server and access logs for this period and tell us whether",
		f"it is related to the incident of 23 December 2026 ({INCIDENT_PAGE}).",
		"",
		"Site details",
		f"- Site: {frappe.local.site}",
		f"- Frappe version: {frappe.__version__}",
		f"- Reported by: {get_user_display_id(frappe.session.user)}",
		"",
		"Event",
		f"- Type: {doc.alert_type} ({doc.severity})",
		f"- What happened: {doc.subject}",
		f"- When: {_when(doc.creation)}",
		f"- User involved: {get_user_display_id(doc.user) if doc.user else 'Unknown'}",
		f"- IP address: {doc.ip_address or 'Unknown'}",
		f"- Record: {reference}",
	]
	if doc.details:
		lines += ["", "Details", *[f"  {line}" for line in doc.details.splitlines()]]
	activity = _activity(doc)
	if activity:
		lines += ["", "Recent login activity for this user or IP", *activity]
	lines += [
		"",
		"What we need",
		"- Log files for this site from the time above until now, to confirm what was accessed.",
		"- Whether any other access from this IP was seen on Frappe Cloud.",
		"",
		"We have not included any passwords, API keys or encryption keys in this report.",
		"",
		"Thank you",
	]
	return "\n".join(lines)
