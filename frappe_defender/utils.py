import frappe
from frappe.utils import cint, get_email_addresses

SETTINGS = "Defender Settings"


def get_settings():
	return frappe.get_cached_doc(SETTINGS)


def never_blocks(fn):
	"""For every hook Frappe Defender adds to other doctypes' saves, deletes and logins: a bug in
	Frappe Defender is logged, and never stops the user's own save, delete or login."""
	import functools

	@functools.wraps(fn)
	def wrapper(*args, **kwargs):
		try:
			return fn(*args, **kwargs)
		except Exception:
			frappe.log_error(title=f"Frappe Defender: {fn.__name__} failed (the save went ahead)")
			return None

	return wrapper


def is_setup_run() -> bool:
	"""True while the site is being installed, migrated or patched, or while Frappe Defender itself
	undoes an attacker's change: no alerts then."""
	flags = frappe.flags
	return bool(
		flags.in_install or flags.in_migrate or flags.in_patch or flags.in_setup_wizard or flags.frappe_defender_undo
	)


def split_lines(value: str | None) -> list[str]:
	return [line.strip() for line in (value or "").replace(",", "\n").splitlines() if line.strip()]


def privileged_roles() -> set[str]:
	roles = set(split_lines(get_settings().privileged_roles))
	return roles or {"System Manager"}


def user_is_privileged(user: str) -> bool:
	if user == "Administrator":
		return True
	return bool(set(frappe.get_roles(user)) & privileged_roles())


def system_manager_emails() -> set[str]:
	users = frappe.get_all(
		"Has Role",
		filters={"role": "System Manager", "parenttype": "User"},
		pluck="parent",
		distinct=True,
	)
	return get_email_addresses(users)


def setting_on(fieldname: str) -> bool:
	return bool(cint(get_settings().get(fieldname)))
