"""Records Security Alerts and delivers them by email, Raven and Telegram.

Pop-ups and bell notifications are sent from live.py, and attack patterns are spotted in attack.py.

An alert never contains a secret value: only who, what, where and when.
"""

import frappe
import requests
from frappe import _
from frappe.utils import get_url_to_form

from frappe_defender.utils import get_settings, split_lines, system_manager_emails

SEVERITY_ICON = {"Low": "🔵", "Medium": "🟡", "High": "🟠", "Critical": "🔴"}
TIMEOUT = 10


def raise_alert(
	alert_type: str,
	severity: str,
	subject: str,
	details: str = "",
	user: str | None = None,
	ip_address: str | None = None,
	reference_doctype: str | None = None,
	reference_name: str | None = None,
	also_notify: dict | None = None,
	deliver_now: bool = False,
) -> str:
	"""Insert a Security Alert and queue its delivery for after the current transaction commits.

	`also_notify` adds channels from before a settings change (keys: emails, raven_bot,
	raven_channel, telegram_chat_id), so someone who switches an alert channel off is still reported
	on the old one. `deliver_now` sends it at once, for when the app is about to go away."""
	alert = frappe.get_doc(
		{
			"doctype": "Security Alert",
			"alert_type": alert_type,
			"severity": severity,
			"subject": subject[:240],
			"details": details,
			"user": user if user and frappe.db.exists("User", user) else None,
			"ip_address": ip_address,
			"reference_doctype": reference_doctype,
			"reference_name": reference_name,
		}
	).insert(ignore_permissions=True)

	if deliver_now and not frappe.in_test:
		deliver(alert.name, also_notify=also_notify)
	elif not frappe.in_test:
		frappe.enqueue(
			"frappe_defender.alerts.deliver",
			alert=alert.name,
			also_notify=also_notify,
			queue="short",
			enqueue_after_commit=True,
		)

	from frappe_defender import attack, live

	live.notify(alert)
	attack.check(alert_type)
	return alert.name


def deliver(alert: str, also_notify: dict | None = None):
	doc = frappe.get_doc("Security Alert", alert)
	settings = get_settings()
	text = _format(doc)
	results: dict[str, str] = {}
	old = also_notify or {}

	recipients = split_lines(settings.alert_email_recipients) or sorted(system_manager_emails())
	recipients = sorted(set(recipients) | set(old.get("emails") or []))
	if recipients:
		results["email"] = _try(
			lambda: frappe.sendmail(
				recipients=recipients,
				subject=f"[Frappe Defender] {doc.severity}: {doc.subject}",
				message=frappe.utils.escape_html(text).replace("\n", "<br>"),
				reference_doctype=doc.doctype,
				reference_name=doc.name,
			)
		)

	if settings.raven_bot and settings.raven_channel:
		results["raven"] = _try(lambda: _send_raven(settings.raven_bot, settings.raven_channel, doc, text))
	old_raven = (old.get("raven_bot"), old.get("raven_channel"))
	if all(old_raven) and old_raven != (settings.raven_bot, settings.raven_channel):
		results["raven (old channel)"] = _try(lambda: _send_raven(*old_raven, doc, text))

	token = settings.get_password("telegram_bot_token", raise_exception=False)
	if token and settings.telegram_chat_id:
		results["telegram"] = _try(
			lambda: _post(
				f"https://api.telegram.org/bot{token}/sendMessage",
				data={"chat_id": settings.telegram_chat_id, "text": text},
			)
		)
	old_chat = old.get("telegram_chat_id")
	if token and old_chat and old_chat != settings.telegram_chat_id:
		results["telegram (old chat)"] = _try(
			lambda: _post(
				f"https://api.telegram.org/bot{token}/sendMessage", data={"chat_id": old_chat, "text": text}
			)
		)

	sent = [k for k, v in results.items() if v == "ok"]
	if not results:
		status = "Not Sent"
	elif len(sent) == len(results):
		status = "Sent"
	elif sent:
		status = "Partly Sent"
	else:
		status = "Not Sent"

	log = "\n".join(f"{k}: {v}" for k, v in results.items()) or "No alert channel is set up."
	doc.db_set({"delivery_status": status, "delivery_log": log}, update_modified=False)


def _format(doc) -> str:
	site = frappe.local.site
	lines = [
		f"{SEVERITY_ICON.get(doc.severity, '')} {doc.severity} security alert on {site}",
		doc.subject,
	]
	if doc.user:
		lines.append(f"User: {frappe.utils.get_user_display_id(doc.user)}")
	if doc.ip_address:
		lines.append(f"IP: {doc.ip_address}")
	if doc.details:
		lines.append(doc.details)
	lines.append(get_url_to_form(doc.doctype, doc.name))
	return "\n".join(lines)


def _send_raven(bot: str, channel: str, doc, text: str):
	"""Post the alert in a Raven channel as a bot, linked to the Security Alert."""
	if "raven" not in frappe.get_installed_apps():
		raise RuntimeError("Raven is not installed on this site")
	frappe.get_doc("Raven Bot", bot).send_message(
		channel_id=channel,
		text=frappe.utils.escape_html(text).replace("\n", "<br>"),
		link_doctype=doc.doctype,
		link_document=doc.name,
	)


def _post(url: str, **kwargs):
	response = requests.post(url, timeout=TIMEOUT, **kwargs)
	response.raise_for_status()


def _try(fn) -> str:
	try:
		fn()
		return "ok"
	except Exception as e:
		# Log the error type only, never the traceback: a webhook error can echo its URL,
		# and the URL is itself a secret.
		frappe.log_error(
			title="Frappe Defender alert delivery failed",
			message=type(e).__name__,
			reference_doctype="Security Alert",
		)
		return f"failed ({type(e).__name__})"
