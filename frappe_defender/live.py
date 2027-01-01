"""Pop-ups and bell notifications, sent the moment an alert is raised.

Email, Raven and Telegram go out from a background job (see alerts.deliver). Pop-ups
go out over Frappe's realtime socket when the request commits, so a System Manager
who is signed in sees the alert at once, even if the background workers are busy.
"""

import frappe
from frappe.utils import get_url_to_form, now_datetime

from frappe_defender.utils import setting_on

EVENT = "frappe_defender_alert"
BELL_SEVERITIES = ("High", "Critical")


def system_managers() -> list[str]:
	users = frappe.get_all(
		"Has Role",
		filters={"role": "System Manager", "parenttype": "User"},
		pluck="parent",
		distinct=True,
	)
	return frappe.get_all("User", filters={"name": ["in", users or [""]], "enabled": 1}, pluck="name")


def payload(alert) -> dict:
	return {
		"name": alert.name,
		"alert_type": alert.alert_type,
		"severity": alert.severity,
		"subject": alert.subject,
		"details": alert.details or "",
		"user": alert.user,
		"ip_address": alert.ip_address,
		"creation": str(alert.creation),
		# Changes whenever an alert is re-sent with new details, so the desk shows it again.
		"version": str(now_datetime()),
		"form_url": get_url_to_form(alert.doctype, alert.name),
	}


def notify(alert, bell: bool = True) -> None:
	"""Show the alert to every signed-in System Manager, and add it to their bell."""
	if frappe.in_test:
		return
	users = system_managers()
	if not users:
		return

	if setting_on("show_desk_popups"):
		message = payload(alert)
		for user in users:
			frappe.publish_realtime(EVENT, message, user=user, after_commit=True)

	if bell and alert.severity in BELL_SEVERITIES:
		from frappe.desk.doctype.notification_log.notification_log import enqueue_create_notification

		emails = frappe.get_all("User", filters={"name": ["in", users]}, pluck="email")
		# Type "Alert" never emails, so this does not repeat the Frappe Defender email.
		enqueue_create_notification(
			[e for e in emails if e],
			{
				"type": "Alert",
				"subject": f"Frappe Defender {alert.severity}: {alert.subject}",
				"email_content": alert.details or "",
				"document_type": alert.doctype,
				"document_name": alert.name,
			},
		)
