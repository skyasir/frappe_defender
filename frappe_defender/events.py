"""Hooks that turn risky changes into Security Alerts.

These are the first moves of an attacker inside a Frappe site: new users, admin roles,
API keys and Server Scripts, plus password guessing to get in. More attack families live
in the detectors package.
"""

import frappe
from frappe.utils import add_to_date, cint, get_user_display_id, now_datetime

from frappe_defender.alerts import raise_alert
from frappe_defender.utils import (
	get_settings,
	is_setup_run,
	never_blocks,
	privileged_roles,
	setting_on,
	user_is_privileged,
)


def _actor() -> str:
	return get_user_display_id(frappe.session.user)


def _ip() -> str | None:
	return getattr(frappe.local, "request_ip", None)


# ------------------------------------------------------------------ User


@never_blocks
def user_validate(doc, method=None):
	"""Note what changed before the save; Password fields are masked once saved."""
	if is_setup_run():
		return

	secret = doc.get("api_secret")
	new_secret = bool(secret) and set(secret) != {"*"}
	new_key = bool(doc.api_key) and doc.has_value_changed("api_key")
	doc.flags.frappe_defender_api_key = new_secret or new_key

	before = doc.get_doc_before_save()
	old_roles = {row.role for row in before.roles} if before else set()
	new_roles = {row.role for row in doc.roles}
	doc.flags.frappe_defender_new_roles = sorted((new_roles - old_roles) & privileged_roles())


@never_blocks
def user_on_update(doc, method=None):
	if is_setup_run() or doc.name == "Guest":
		return

	who = get_user_display_id(doc.name)

	if doc.flags.in_insert and setting_on("alert_on_new_user"):
		desk_user = doc.user_type == "System User"
		raise_alert(
			"New User",
			"High" if desk_user else "Medium",
			f"New {'desk' if desk_user else 'website'} user {who} created by {_actor()}",
			user=doc.name,
			ip_address=_ip(),
			reference_doctype="User",
			reference_name=doc.name,
		)

	if doc.flags.frappe_defender_new_roles and setting_on("alert_on_privileged_role"):
		roles = ", ".join(doc.flags.frappe_defender_new_roles)
		raise_alert(
			"Privileged Role",
			"Critical",
			f"{who} was given {roles} by {_actor()}",
			details="If you did not expect this, disable the user and check the Activity Log.",
			user=doc.name,
			ip_address=_ip(),
			reference_doctype="User",
			reference_name=doc.name,
		)

	if doc.flags.frappe_defender_api_key and setting_on("alert_on_api_key"):
		raise_alert(
			"API Key",
			"Critical" if user_is_privileged(doc.name) else "High",
			f"API key generated for {who} by {_actor()}",
			details="Anyone holding this key can act as the user without a password or 2FA.",
			user=doc.name,
			ip_address=_ip(),
			reference_doctype="User",
			reference_name=doc.name,
		)

	doc.flags.frappe_defender_new_roles = None
	doc.flags.frappe_defender_api_key = None


# ------------------------------------------------------------------ Server Script


@never_blocks
def server_script_on_update(doc, method=None):
	if is_setup_run() or not setting_on("alert_on_server_script"):
		return

	created = bool(doc.flags.in_insert)
	if not created and not doc.has_value_changed("script") and not doc.has_value_changed("disabled"):
		return

	exposed = doc.script_type == "API" and not cint(doc.disabled)
	target = doc.api_method or doc.reference_doctype or doc.event_frequency or ""
	raise_alert(
		"Server Script",
		"Critical" if exposed else "High",
		f"Server Script '{doc.name}' {'created' if created else 'changed'} by {_actor()}",
		details=(
			f"Type: {doc.script_type} {target}\n"
			f"Enabled: {'no' if cint(doc.disabled) else 'yes'}\n"
			f"Lines: {len((doc.script or '').splitlines())}\n"
			"Attackers used Server Scripts to keep access to breached sites. Check it was you."
		),
		ip_address=_ip(),
		reference_doctype="Server Script",
		reference_name=doc.name,
	)


# ------------------------------------------------------------------ Logins


@never_blocks
def activity_log_after_insert(doc, method=None):
	"""Count failed logins per IP; alert once per window when the threshold is crossed."""
	if doc.operation != "Login" or doc.status != "Failed" or not setting_on("alert_on_failed_logins"):
		return

	settings = get_settings()
	threshold = cint(settings.failed_login_threshold) or 10
	window = cint(settings.failed_login_window) or 10
	ip = doc.ip_address
	if not ip:
		return

	cache_key = f"frappe_defender:failed_login_alerted:{ip}"
	if frappe.cache.get_value(cache_key):
		return

	since = add_to_date(now_datetime(), minutes=-window)
	failures = frappe.get_all(
		"Activity Log",
		filters={
			"operation": "Login",
			"status": "Failed",
			"ip_address": ip,
			"creation": (">=", since),
		},
		pluck="user",
	)
	if len(failures) < threshold:
		return

	frappe.cache.set_value(cache_key, 1, expires_in_sec=window * 60)
	targets = sorted({u for u in failures if u})
	raise_alert(
		"Failed Logins",
		"High",
		f"{len(failures)} failed logins from {ip} in {window} minutes",
		details=(
			f"Accounts tried: {', '.join(targets[:10])}{' …' if len(targets) > 10 else ''}\n"
			"This looks like password guessing. Make sure those users have strong passwords and 2FA."
		),
		ip_address=ip,
	)


@never_blocks
def on_login(login_manager):
	"""Alert when a privileged user logs in from an IP they never used before."""
	if not setting_on("alert_on_new_ip_login"):
		return

	user = login_manager.user
	ip = _ip()
	if not user or not ip or not user_is_privileged(user):
		return

	past = {"user": user, "operation": "Login", "status": "Success"}
	if not frappe.db.exists("Activity Log", past):
		return  # first login on record: nothing to compare against
	if frappe.db.exists("Activity Log", {**past, "ip_address": ip}):
		return

	raise_alert(
		"New IP Login",
		"Medium",
		f"{get_user_display_id(user)} logged in from a new IP {ip}",
		details="If this was not them, reset their password and end their sessions.",
		user=user,
		ip_address=ip,
		reference_doctype="User",
		reference_name=user,
	)
