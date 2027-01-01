"""The incident behind an alert: the changes an attacker made and how to undo them, a status, the
response steps ticked off, and a log of who did what.

Undoing never deletes anything. It disables the user, script or webhook, removes the role or
revokes the API key, so a mistake can be put back from Desk. Every method is for System Managers.
"""

import re
from contextlib import contextmanager

import frappe
from frappe import _
from frappe.utils import add_to_date, cint, get_fullname, get_user_display_id

from frappe_defender.attack import ATTACK_TYPES, window_minutes

STATUSES = ("Open", "Investigating", "Resolved")
CHANGE_FIELDS = [
	"name",
	"alert_type",
	"severity",
	"subject",
	"creation",
	"user",
	"ip_address",
	"reference_doctype",
	"reference_name",
]
CHANNELS = {"email": "Sent by email", "raven": "Posted in Raven", "telegram": "Sent to Telegram"}


# ------------------------------------------------------------------ Undo actions


@contextmanager
def _quietly():
	"""Frappe Defender's own fixes are not new risky changes: keep the detectors quiet while they run."""
	frappe.flags.frappe_defender_undo = True
	try:
		yield
	finally:
		frappe.flags.frappe_defender_undo = False


def _roles_given(change) -> list[str]:
	match = re.search(r" was given (.+?) by ", change.subject or "")
	return [r.strip() for r in match.group(1).split(",")] if match else []


def _user_roles(user: str) -> set[str]:
	return set(frappe.get_all("Has Role", filters={"parent": user, "parenttype": "User"}, pluck="role"))


def _check_user(user: str):
	if user in ("Administrator", "Guest"):
		frappe.throw(_("Frappe Defender does not change the {0} account.").format(user))
	if user == frappe.session.user:
		frappe.throw(_("You cannot do this to your own account."))


def disable_user(user: str):
	_check_user(user)
	doc = frappe.get_doc("User", user)
	if cint(doc.enabled):
		doc.enabled = 0
		doc.save(ignore_permissions=True)
	from frappe.sessions import clear_sessions

	clear_sessions(user=user, force=True)


def _remove_roles(user: str, roles: list[str]):
	_check_user(user)
	doc = frappe.get_doc("User", user)
	doc.flags.ignore_permissions = True
	doc.remove_roles(*roles)


def _revoke_key(user: str):
	from frappe.utils.password import remove_encrypted_password

	doc = frappe.get_doc("User", user)
	doc.api_key = None
	doc.save(ignore_permissions=True)
	remove_encrypted_password("User", user, "api_secret")


def _switch_off(doctype: str, name: str, field: str, value: int):
	doc = frappe.get_doc(doctype, name)
	doc.set(field, value)
	doc.save(ignore_permissions=True)


# What Frappe Defender can undo, by alert type and the document it points at:
# (button label, is it undone already, undo it, what the log says).
def _toggle(doctype: str, field: str, off: int, label: str, what: str):
	return (
		label,
		lambda c: cint(frappe.db.get_value(doctype, c.reference_name, field)) == off,
		lambda c: _switch_off(doctype, c.reference_name, field, off),
		lambda c: f"Disabled {what} {c.reference_name}",
	)


UNDO = {
	("New User", "User"): (
		"Disable user",
		lambda c: not cint(frappe.db.get_value("User", c.reference_name, "enabled")),
		lambda c: disable_user(c.reference_name),
		lambda c: f"Disabled {c.reference_name} and signed them out",
	),
	("Privileged Role", "User"): (
		"Remove role",
		lambda c: not (set(_roles_given(c)) & _user_roles(c.reference_name)),
		lambda c: _remove_roles(c.reference_name, _roles_given(c)),
		lambda c: f"Removed {', '.join(_roles_given(c))} from {c.reference_name}",
	),
	("API Key", "User"): (
		"Revoke key",
		lambda c: not frappe.db.get_value("User", c.reference_name, "api_key"),
		lambda c: _revoke_key(c.reference_name),
		lambda c: f"Revoked the API key of {c.reference_name}",
	),
	("Server Script", "Server Script"): _toggle("Server Script", "disabled", 1, "Disable script", "Server Script"),
	("Client Script", "Client Script"): _toggle("Client Script", "enabled", 0, "Disable script", "Client Script"),
	("Integration Change", "Webhook"): _toggle("Webhook", "enabled", 0, "Disable webhook", "webhook"),
	("Integration Change", "Social Login Key"): _toggle(
		"Social Login Key", "enable_social_login", 0, "Turn off", "social login"
	),
}


def _undo_of(change):
	undo = UNDO.get((change.alert_type, change.reference_doctype))
	if not undo or not change.reference_name:
		return None
	if not frappe.db.exists(change.reference_doctype, change.reference_name):
		return None
	if change.reference_doctype == "User" and change.reference_name in ("Administrator", "Guest"):
		return None
	if change.alert_type == "Privileged Role" and not _roles_given(change):
		return None
	return undo


# ------------------------------------------------------------------ Reading an incident


def changes_of(alert) -> list:
	"""The single changes behind an alert: the alert itself, or every change in an attack."""
	if alert.alert_type != "Possible Attack":
		return [frappe._dict({f: alert.get(f) for f in CHANGE_FIELDS})]
	rows = frappe.get_all(
		"Security Alert", filters={"attack": alert.name}, fields=CHANGE_FIELDS, order_by="creation asc"
	)
	if rows:
		return rows
	# Attacks raised before changes were linked: the changes in the window around it.
	window = window_minutes()
	return frappe.get_all(
		"Security Alert",
		filters={
			"alert_type": ["in", ATTACK_TYPES],
			"creation": [
				"between",
				[add_to_date(alert.creation, minutes=-window), add_to_date(alert.creation, minutes=window)],
			],
		},
		fields=CHANGE_FIELDS,
		order_by="creation asc",
	)


def _log(alert) -> list[dict]:
	entries = [{"text": "Frappe Defender raised this alert", "at": alert.creation, "icon": "lucide-siren"}]
	for line in (alert.delivery_log or "").splitlines():
		channel, _sep, result = line.partition(":")
		if channel.strip() in CHANNELS:
			ok = result.strip() == "ok"
			text = CHANNELS[channel.strip()] if ok else f"{channel.strip().title()} failed: {result.strip()}"
			entries.append({"text": text, "at": alert.creation, "icon": "lucide-send" if ok else "lucide-circle-alert"})
	if alert.reported_on:
		entries.append({"text": "Reported to Frappe", "at": alert.reported_on, "icon": "lucide-life-buoy"})
	for c in frappe.get_all(
		"Comment",
		filters={"reference_doctype": "Security Alert", "reference_name": alert.name, "comment_type": "Info"},
		fields=["content", "owner", "creation"],
		order_by="creation asc",
	):
		entries.append(
			{
				"text": frappe.utils.strip_html(c.content),
				"by": get_fullname(c.owner),
				"at": c.creation,
				"icon": "lucide-user-check",
			}
		)
	return sorted(entries, key=lambda e: str(e["at"]))


def _steps_done(alert) -> list[str]:
	return [s for s in (alert.steps_done or "").splitlines() if s.strip()]


@frappe.whitelist(methods=["GET"])
def get_incident(name: str) -> dict:
	frappe.only_for("System Manager")
	alert = frappe.get_doc("Security Alert", name)
	changes = []
	for c in changes_of(alert):
		undo = _undo_of(c)
		changes.append(
			{
				**c,
				"undo": {"action": undo[0], "done": bool(undo[1](c))} if undo else None,
			}
		)
	return {
		"status": alert.incident_status or "Open",
		"changes": changes,
		"steps_done": _steps_done(alert),
		"log": _log(alert),
	}


# ------------------------------------------------------------------ Acting on it


def _note(alert, text: str):
	alert.add_comment("Info", frappe.utils.escape_html(text))


def _start(alert):
	if (alert.incident_status or "Open") == "Open":
		alert.db_set("incident_status", "Investigating", update_modified=False)


def _undo_one(alert, change_name: str) -> str | None:
	names = {c.name for c in changes_of(alert)}
	if change_name not in names:
		frappe.throw(_("That change is not part of this alert."))
	change = frappe._dict(frappe.db.get_value("Security Alert", change_name, CHANGE_FIELDS, as_dict=True))
	undo = _undo_of(change)
	if not undo:
		frappe.throw(_("Frappe Defender cannot undo this change. Open it in Desk instead."))
	if undo[1](change):
		return None
	with _quietly():
		undo[2](change)
	frappe.db.set_value("Security Alert", change_name, "acknowledged", 1, update_modified=False)
	result = undo[3](change)
	_note(alert, result)
	return result


@frappe.whitelist(methods=["POST"])
def undo(name: str, change: str) -> str | None:
	"""Undo one change. Returns what was done, for the toast and the log."""
	frappe.only_for("System Manager")
	alert = frappe.get_doc("Security Alert", name)
	result = _undo_one(alert, change)
	_start(alert)
	return result


@frappe.whitelist(methods=["POST"])
def undo_all(name: str) -> list[str]:
	frappe.only_for("System Manager")
	alert = frappe.get_doc("Security Alert", name)
	done = []
	for c in changes_of(alert):
		undo = _undo_of(c)
		if undo and not undo[1](c):
			result = _undo_one(alert, c.name)
			if result:
				done.append(result)
	_start(alert)
	return done


@frappe.whitelist(methods=["POST"])
def set_status(name: str, status: str) -> str:
	frappe.only_for("System Manager")
	if status not in STATUSES:
		frappe.throw(_("Status must be one of {0}").format(", ".join(STATUSES)))
	alert = frappe.get_doc("Security Alert", name)
	if alert.incident_status == status:
		return status
	values = {"incident_status": status}
	if status == "Resolved":
		values["acknowledged"] = 1
	alert.db_set(values, update_modified=False)
	_note(alert, f"Marked the incident {status.lower()}")
	return status


@frappe.whitelist(methods=["POST"])
def tick(name: str, step: str, done: int | str = 1) -> list[str]:
	"""Tick a response step off, or back on. Ticks are kept on the alert, so the whole team sees them."""
	frappe.only_for("System Manager")
	alert = frappe.get_doc("Security Alert", name)
	steps = _steps_done(alert)
	step = step.strip()[:240]
	if cint(done) and step not in steps:
		steps.append(step)
		_note(alert, f"Done: {step}")
		_start(alert)
	elif not cint(done) and step in steps:
		steps.remove(step)
	alert.db_set("steps_done", "\n".join(steps), update_modified=False)
	return steps


# ------------------------------------------------------------------ Who can get in


@frappe.whitelist(methods=["GET"])
def get_access() -> dict:
	"""Every enabled desk user: roles, 2FA, API key and last login, with anything worth a look flagged."""
	frappe.only_for("System Manager")
	from frappe.twofactor import two_factor_is_enabled_for_
	from frappe.utils import add_days, getdate, pretty_date, today

	from frappe_defender.api.dashboard import STALE_DAYS, _admins
	from frappe_defender.utils import privileged_roles

	two_fa_on = cint(frappe.get_system_settings("enable_two_factor_auth"))
	privileged = privileged_roles()
	admins = _admins()
	stale_before = getdate(add_days(today(), -STALE_DAYS))
	hidden_roles = {"All", "Guest", "Desk User"}

	recent = {}
	for a in frappe.get_all(
		"Security Alert",
		filters={
			"reference_doctype": "User",
			"alert_type": ["in", ["New User", "Privileged Role", "API Key"]],
			"creation": [">=", add_days(today(), -7)],
		},
		fields=["reference_name", "alert_type", "subject", "creation"],
		order_by="creation desc",
	):
		# All of them, most serious first; each person is flagged for the first that still stands.
		recent.setdefault(a.reference_name, []).append(a)
	rank = ("Privileged Role", "API Key", "New User")
	for found in recent.values():
		found.sort(key=lambda a: rank.index(a.alert_type))

	people = []
	for u in frappe.get_all(
		"User",
		filters={"enabled": 1, "user_type": "System User", "name": ["!=", "Guest"]},
		fields=["name", "full_name", "user_image", "api_key", "last_login", "last_ip", "creation"],
		order_by="full_name asc",
	):
		# Admin roles first: they are what matters here.
		roles = sorted(_user_roles(u.name) - hidden_roles, key=lambda r: (r not in privileged, r))
		admin = u.name in admins
		flag = None
		standing = [a for a in recent.get(u.name, []) if not _undone(a, u, roles)]
		if standing:
			a = standing[0]
			when = pretty_date(a.creation)
			flag = {
				"New User": f"Created {when}",
				"Privileged Role": f"Given {', '.join(_roles_given(a)) or 'an admin role'} {when}",
				"API Key": f"API key made {when}",
			}[a.alert_type]
		elif admin and u.api_key and u.name != "Administrator":
			flag = "Admin with an API key"
		elif (
			admin
			and u.name != "Administrator"
			and getdate(u.creation) < stale_before
			and (not u.last_login or getdate(u.last_login) < stale_before)
		):
			flag = f"Admin, no login in {STALE_DAYS} days"
		people.append(
			{
				"name": u.name,
				"full_name": u.full_name or u.name,
				"image": u.user_image,
				"roles": roles,
				"admin": admin,
				"two_fa": bool(two_fa_on and two_factor_is_enabled_for_(u.name)),
				"api_key": bool(u.api_key),
				"last_login": u.last_login,
				"last_ip": u.last_ip,
				"flag": flag,
				"can_disable": u.name not in ("Administrator", frappe.session.user),
			}
		)
	people.sort(key=lambda p: (not p["flag"], not p["admin"], p["full_name"].lower()))
	return {"people": people, "two_fa_required": bool(two_fa_on and all(p["two_fa"] for p in people if p["admin"]))}


def _undone(alert, user, roles) -> bool:
	"""A flagged change that has since been put back: the role removed or the key revoked."""
	if alert.alert_type == "Privileged Role":
		return not set(_roles_given(alert)) & set(roles)
	if alert.alert_type == "API Key":
		return not user.api_key
	return False


@frappe.whitelist(methods=["POST"])
def disable(user: str) -> str:
	frappe.only_for("System Manager")
	with _quietly():
		disable_user(user)
	return get_user_display_id(user)


@frappe.whitelist(methods=["POST"])
def require_2fa_for_admins() -> list[str]:
	"""Turn on 2FA for the site and require it for every privileged role."""
	frappe.only_for("System Manager")
	from frappe_defender.utils import privileged_roles

	with _quietly():
		settings = frappe.get_doc("System Settings")
		if not cint(settings.enable_two_factor_auth):
			settings.enable_two_factor_auth = 1
			settings.save(ignore_permissions=True)
		roles = []
		for role in sorted(privileged_roles()):
			if frappe.db.exists("Role", role) and not cint(frappe.db.get_value("Role", role, "two_factor_auth")):
				doc = frappe.get_doc("Role", role)
				doc.two_factor_auth = 1
				doc.save(ignore_permissions=True)
				roles.append(role)
	return roles
