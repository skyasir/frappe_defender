"""Access opened up, borrowed or guessed.

- Permissions given to Guest or All: anyone, even signed out, can read or change data.
- Impersonation: an admin acting as another user.
- Password spraying: a few guesses against many accounts, often from many IPs, which
  slips under the per-IP failed-login limit.
"""

import frappe
from frappe.utils import add_to_date, cint, now_datetime

from frappe_defender.alerts import raise_alert
from frappe_defender.detectors import actor, ip, skip
from frappe_defender.utils import never_blocks

OPEN_ROLES = {"Guest", "All"}
WRITE_PERMS = ("write", "create", "delete", "submit", "cancel", "import")
SPRAY_WINDOW, SPRAY_USERS = 10, 5


@never_blocks
def custom_docperm_on_update(doc, method=None):
	if skip("alert_on_permissions") or doc.role not in OPEN_ROLES:
		return
	granted = [p for p in ("read", *WRITE_PERMS) if cint(doc.get(p))]
	if not granted:
		return
	writes = [p for p in granted if p != "read"]
	raise_alert(
		"Permission Change",
		"Critical" if writes or doc.role == "Guest" else "High",
		f"{doc.role} can now {', '.join(granted)} {doc.parent}",
		details=(
			f"Changed by {actor()}. "
			+ ("Guest means anyone, without signing in." if doc.role == "Guest" else "All means every user.")
			+ " Remove this unless it is meant to be public."
		),
		ip_address=ip(),
		reference_doctype="DocType",
		reference_name=doc.parent,
	)


@never_blocks
def activity_log_after_insert(doc, method=None):
	if doc.operation == "Impersonate":
		_impersonation(doc)
	elif doc.operation == "Login" and doc.status == "Failed":
		_spraying(doc)


def _impersonation(doc):
	if skip("alert_on_impersonation"):
		return
	raise_alert(
		"Impersonation",
		"High",
		doc.subject or f"{actor()} impersonated {doc.user}",
		details="The impersonator can do anything that user can. Check it was for a support reason.",
		user=doc.user if frappe.db.exists("User", doc.user) else None,
		ip_address=ip(),
		reference_doctype=doc.doctype,
		reference_name=doc.name,
	)


def _spraying(doc):
	if skip("alert_on_password_spraying"):
		return
	cache_key = "frappe_defender:spraying_alerted"
	if frappe.cache.get_value(cache_key):
		return
	rows = frappe.get_all(
		"Activity Log",
		filters={
			"operation": "Login",
			"status": "Failed",
			"creation": [">=", add_to_date(now_datetime(), minutes=-SPRAY_WINDOW)],
		},
		fields=["user", "ip_address"],
	)
	users = {r.user for r in rows if r.user}
	if len(users) < SPRAY_USERS:
		return
	ips = {r.ip_address for r in rows if r.ip_address}
	frappe.cache.set_value(cache_key, 1, expires_in_sec=SPRAY_WINDOW * 60)
	raise_alert(
		"Password Spraying",
		"High",
		f"Failed logins on {len(users)} accounts from {len(ips)} IP{'s' if len(ips) != 1 else ''}"
		f" in {SPRAY_WINDOW} minutes",
		details=(
			f"Accounts: {', '.join(sorted(users)[:10])}{' …' if len(users) > 10 else ''}\n"
			"Someone is trying common passwords on many accounts at once. "
			"Turn on 2FA and a strong password policy."
		),
		ip_address=doc.ip_address,
	)
