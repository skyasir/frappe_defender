"""Security settings weakened.

An attacker with admin access often lowers the defences first: turns off 2FA, relaxes
the password policy, allows more guesses or longer sessions, or opens public signup.
"""

from frappe.utils import cint

from frappe_defender.alerts import raise_alert
from frappe_defender.detectors import actor, ip, skip
from frappe_defender.utils import never_blocks


def _hours(value) -> int:
	try:
		return int(str(value or "0").split(":")[0])
	except ValueError:
		return 0


# fieldname: (label, is_weaker(before, after), critical)
SYSTEM_SETTINGS_RULES = {
	"enable_two_factor_auth": ("2FA turned off", lambda b, a: cint(b) and not cint(a), True),
	"enable_password_policy": ("Password policy turned off", lambda b, a: cint(b) and not cint(a), False),
	"minimum_password_score": ("Minimum password score lowered", lambda b, a: cint(a) < cint(b), False),
	"allow_consecutive_login_attempts": (
		"More failed logins allowed before lockout",
		lambda b, a: cint(a) > cint(b) or (cint(b) and not cint(a)),
		False,
	),
	"allow_login_after_fail": ("Lockout made shorter", lambda b, a: cint(a) < cint(b), False),
	"session_expiry": ("Sessions made longer", lambda b, a: _hours(a) > _hours(b), False),
	"allow_guests_to_upload_files": (
		"Guests allowed to upload files",
		lambda b, a: not cint(b) and cint(a),
		False,
	),
	"deny_multiple_sessions": (
		"Multiple sessions per user allowed",
		lambda b, a: cint(b) and not cint(a),
		False,
	),
	"allow_error_traceback": ("Error tracebacks shown to users", lambda b, a: not cint(b) and cint(a), False),
}


@never_blocks
def system_settings_on_update(doc, method=None):
	if skip("alert_on_settings_change"):
		return
	before = doc.get_doc_before_save()
	if not before:
		return
	changes, critical = [], False
	for field, (label, weaker, is_critical) in SYSTEM_SETTINGS_RULES.items():
		if not doc.meta.has_field(field):
			continue
		old, new = before.get(field), doc.get(field)
		if old != new and weaker(old, new):
			changes.append(f"- {label} ({old or 'empty'} → {new or 'empty'})")
			critical = critical or is_critical
	if not changes:
		return
	raise_alert(
		"Settings Weakened",
		"Critical" if critical else "High",
		f"Security settings weakened by {actor()}",
		details="\n".join(
			[*changes, "", "If you did not make this change, undo it and check who has System Manager."]
		),
		ip_address=ip(),
		reference_doctype="System Settings",
		reference_name="System Settings",
	)


@never_blocks
def website_settings_on_update(doc, method=None):
	if skip("alert_on_settings_change"):
		return
	before = doc.get_doc_before_save()
	if before and cint(before.disable_signup) and not cint(doc.disable_signup):
		raise_alert(
			"Settings Weakened",
			"High",
			f"Public signup turned on by {actor()}",
			details="Anyone can now create an account on this site. Turn it off unless you meant to.",
			ip_address=ip(),
			reference_doctype="Website Settings",
			reference_name="Website Settings",
		)
