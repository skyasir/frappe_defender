"""The security checks behind the Frappe Defender score.

Each check returns a Result. Checks only read settings and counts; none of them read or
show a secret value.
"""

from collections.abc import Callable
from dataclasses import asdict, dataclass

import frappe
from frappe.utils import add_days, cint, now_datetime

WEIGHT = {"Low": 1, "Medium": 2, "High": 3, "Critical": 5}
CREDIT = {"Pass": 1.0, "Warn": 0.5, "Fail": 0.0}


@dataclass
class Result:
	check: str
	category: str
	status: str  # Pass / Warn / Fail
	severity: str  # Low / Medium / High / Critical
	detail: str
	how_to_fix: str = ""
	fix_route: str = ""

	def as_row(self) -> dict:
		return asdict(self)


CHECKS: list[Callable[[], Result]] = []


def check(fn: Callable[[], Result]) -> Callable[[], Result]:
	CHECKS.append(fn)
	return fn


def sys_setting(fieldname: str):
	return frappe.db.get_single_value("System Settings", fieldname)


SYSTEM_SETTINGS = "/desk/system-settings"


# ------------------------------------------------------------------ Login


@check
def password_policy() -> Result:
	enabled = cint(sys_setting("enable_password_policy"))
	score = cint(sys_setting("minimum_password_score"))
	ok = enabled and score >= 3
	return Result(
		"Strong password policy",
		"Login",
		"Pass" if ok else ("Warn" if enabled else "Fail"),
		"High",
		f"Password policy {'on' if enabled else 'off'}, minimum score {score} of 4.",
		"System Settings → Password: turn on Enable Password Policy and set Minimum Password Score to 3 or 4.",
		SYSTEM_SETTINGS,
	)


@check
def login_lockout() -> Result:
	attempts = cint(sys_setting("allow_consecutive_login_attempts"))
	lock_for = cint(sys_setting("allow_login_after_fail"))
	ok = 0 < attempts <= 5 and lock_for >= 300
	return Result(
		"Lock out password guessing",
		"Login",
		"Pass" if ok else "Fail",
		"High",
		f"{attempts or 'Unlimited'} attempts allowed, then locked for {lock_for} seconds.",
		"Set Allow Consecutive Login Attempts to 3 to 5 and Allow Login After Fail to 600 seconds or more.",
		SYSTEM_SETTINGS,
	)


@check
def two_factor_enabled() -> Result:
	enabled = cint(sys_setting("enable_two_factor_auth"))
	method = sys_setting("two_factor_method") or ""
	return Result(
		"Two-factor authentication",
		"Login",
		"Pass" if enabled else "Fail",
		"Critical",
		f"2FA is {'on (' + method + ')' if enabled else 'off'}.",
		"System Settings → Login: turn on Enable Two Factor Auth, preferably with the OTP App method.",
		SYSTEM_SETTINGS,
	)


@check
def two_factor_on_admin_roles() -> Result:
	from frappe_defender.utils import privileged_roles

	roles = sorted(privileged_roles())
	missing = [
		r
		for r in roles
		if frappe.db.exists("Role", r) and not frappe.db.get_value("Role", r, "two_factor_auth")
	]
	return Result(
		"2FA required for admin roles",
		"Login",
		"Fail" if missing else "Pass",
		"Critical",
		f"Not required for: {', '.join(missing)}." if missing else f"Required for {', '.join(roles)}.",
		"Open each Role and tick Two Factor Authentication.",
		f"/desk/role/{missing[0]}" if missing else "",
	)


@check
def session_expiry() -> Result:
	value = sys_setting("session_expiry") or "170:00"
	try:
		hours, _, minutes = str(value).partition(":")
		hours, minutes = int(hours), int(minutes or 0)
	except ValueError:
		hours, minutes = 999, 0
	length = f"{hours} hours" + (f" {minutes} minutes" if minutes else "")
	return Result(
		"Short sessions",
		"Login",
		"Pass" if (hours, minutes) <= (24, 0) else "Warn",
		"Medium",
		f"Idle sessions stay logged in for {length}.",
		"Set Session Expiry to 12:00 or less so stolen sessions die quickly.",
		SYSTEM_SETTINGS,
	)


# ------------------------------------------------------------------ Users


@check
def signup_disabled() -> Result:
	disabled = cint(frappe.db.get_single_value("Website Settings", "disable_signup"))
	return Result(
		"Public signup off",
		"Users",
		"Pass" if disabled else "Warn",
		"Medium",
		"Anyone can create an account on the website." if not disabled else "Signup is off.",
		"Website Settings → turn on Disable Signup, unless you run a portal that needs it.",
		"/desk/website-settings",
	)


@check
def administrator_login_used() -> Result:
	since = add_days(now_datetime(), -30)
	count = frappe.db.count(
		"Activity Log",
		{"user": "Administrator", "operation": "Login", "status": "Success", "creation": (">=", since)},
	)
	return Result(
		"Administrator not used day to day",
		"Users",
		"Warn" if count else "Pass",
		"Medium",
		f"Administrator logged in {count} times in the last 30 days.",
		"Give each person a named account with only the roles they need, and keep Administrator for emergencies.",
		"/desk/activity-log?user=Administrator",
	)


@check
def system_manager_count() -> Result:
	users = frappe.get_all(
		"Has Role",
		filters={"role": "System Manager", "parenttype": "User", "parent": ("not in", ["Administrator"])},
		pluck="parent",
		distinct=True,
	)
	enabled = frappe.get_all("User", filters={"name": ("in", users or [""]), "enabled": 1}, pluck="name")
	n = len(enabled)
	return Result(
		"Few System Managers",
		"Users",
		"Pass" if n <= 3 else "Warn",
		"High",
		f"{n} enabled users have System Manager.",
		"Remove System Manager from anyone who does not run the site. Fewer admins means fewer accounts to steal.",
		"/desk/user?role=System Manager",
	)


@check
def stale_users() -> Result:
	cutoff = add_days(now_datetime(), -90)
	stale = frappe.get_all(
		"User",
		filters={
			"enabled": 1,
			"user_type": "System User",
			"name": ("not in", frappe.STANDARD_USERS),
			"last_active": ("<", cutoff),
		},
		pluck="name",
	)
	return Result(
		"No forgotten desk users",
		"Users",
		"Warn" if stale else "Pass",
		"Medium",
		f"{len(stale)} desk users have not been active for 90 days."
		if stale
		else "All desk users are active.",
		"Disable users who left or no longer need access.",
		"/desk/user?enabled=1&user_type=System User",
	)


# ------------------------------------------------------------------ Access


@check
def administrator_api_key() -> Result:
	has_key = bool(frappe.db.get_value("User", "Administrator", "api_key"))
	return Result(
		"No API key on Administrator",
		"Access",
		"Fail" if has_key else "Pass",
		"Critical",
		"Administrator has an API key." if has_key else "Administrator has no API key.",
		"Create a separate integration user with only the roles it needs, give it the key, "
		"and remove the key from Administrator.",
		"/desk/user/Administrator",
	)


@check
def api_keys_on_admins() -> Result:
	from frappe_defender.utils import user_is_privileged

	users = frappe.get_all(
		"User",
		filters={"api_key": ("is", "set"), "enabled": 1, "name": ("!=", "Administrator")},
		pluck="name",
	)
	privileged = [u for u in users if user_is_privileged(u)]
	return Result(
		"API keys only on limited users",
		"Access",
		"Warn" if privileged else "Pass",
		"High",
		f"{len(users)} users have API keys; {len(privileged)} of them are admins.",
		"Integrations should use their own user with the fewest roles, never an admin account.",
		"/desk/user?api_key=%5B%22is%22%2C%22set%22%5D",
	)


@check
def server_scripts() -> Result:
	try:
		from frappe.utils.safe_exec import is_safe_exec_enabled

		enabled = is_safe_exec_enabled()
	except ImportError:
		enabled = bool(cint(frappe.conf.get("server_script_enabled")))
	active = frappe.db.count("Server Script", {"disabled": 0}) if enabled else 0
	api = frappe.db.count("Server Script", {"disabled": 0, "script_type": "API"}) if enabled else 0
	return Result(
		"Server Scripts kept to a minimum",
		"Access",
		"Pass" if not enabled else ("Warn" if active else "Pass"),
		"High",
		f"Server Scripts are {'on' if enabled else 'off'}; {active} active, {api} exposed as API."
		if enabled
		else "Server Scripts are off.",
		"Turn off server_script_enabled if you do not use them, and review every active script.",
		"/desk/server-script?disabled=0",
	)


@check
def guest_permissions() -> Result:
	"""Anyone, even signed out, can change these DocTypes."""
	open_to_guest = sorted(
		set(
			frappe.get_all(
				"Custom DocPerm",
				filters={"role": "Guest"},
				or_filters={"write": 1, "create": 1, "delete": 1, "submit": 1},
				pluck="parent",
			)
		)
	)
	return Result(
		"Nothing writable by Guest",
		"Access",
		"Fail" if open_to_guest else "Pass",
		"Critical",
		f"Guest can change: {', '.join(open_to_guest[:5])}{' …' if len(open_to_guest) > 5 else ''}."
		if open_to_guest
		else "Signed-out visitors cannot change any DocType.",
		"Open Role Permissions Manager and remove write, create and delete from Guest.",
		"/desk/permission-manager",
	)


@check
def outgoing_webhooks() -> Result:
	"""Every enabled Webhook copies data to another server."""
	from urllib.parse import urlparse

	urls = frappe.get_all("Webhook", filters={"enabled": 1}, pluck="request_url")
	hosts = sorted({urlparse(u or "").hostname or "?" for u in urls})
	return Result(
		"Webhooks you recognise",
		"Data",
		"Warn" if hosts else "Pass",
		"Medium",
		f"{len(urls)} active Webhook(s) send data to: {', '.join(hosts[:5])}{' …' if len(hosts) > 5 else ''}."
		if hosts
		else "No active Webhooks send data out.",
		"Open each Webhook and disable any whose host you do not recognise.",
		"/desk/webhook?enabled=1",
	)


@check
def client_scripts() -> Result:
	"""Code that runs in every user's browser."""
	count = frappe.db.count("Client Script", {"enabled": 1})
	website_js = bool((frappe.db.get_single_value("Website Script", "javascript") or "").strip())
	risky = count or website_js
	return Result(
		"Browser scripts reviewed",
		"Access",
		"Warn" if risky else "Pass",
		"Medium",
		f"{count} active Client Script(s){' and website JavaScript' if website_js else ''}."
		if risky
		else "No Client Scripts or website JavaScript.",
		"Review each script: attackers use them to capture passwords and sessions.",
		"/desk/client-script?enabled=1",
	)


# ------------------------------------------------------------------ Secrets


@check
def secret_rotation() -> Result:
	rows = frappe.get_all("Stored Secret", filters={"still_present": 1}, fields=["status"])
	due = sum(1 for r in rows if r.status == "Rotate Now")
	soon = sum(1 for r in rows if r.status in ("Rotate Soon", "Not Tracked Yet"))
	return Result(
		"Secrets rotated on time",
		"Secrets",
		"Fail" if due else ("Warn" if soon else "Pass"),
		"High",
		f"{len(rows)} stored secrets: {due} overdue, {soon} due soon or not tracked yet.",
		"Rotate each secret at its provider (not just in Frappe), then save the new value here.",
		"/desk/stored-secret?status=Rotate Now",
	)


# ------------------------------------------------------------------ Monitoring


@check
def alert_channel() -> Result:
	from frappe_defender.utils import get_settings

	s = get_settings()
	channels = [
		name
		for name, on in (
			("email", True),
			("Raven", s.raven_bot and s.raven_channel),
			("Telegram", s.get_password("telegram_bot_token", raise_exception=False) and s.telegram_chat_id),
		)
		if on
	]
	return Result(
		"Alerts reach a phone",
		"Monitoring",
		"Pass" if len(channels) > 1 else "Warn",
		"Medium",
		f"Alerts go to: {', '.join(channels)}.",
		"Add a Raven channel or Telegram. Attacks move in minutes; email alone is slow.",
		"/desk/defender-settings",
	)


@check
def custom_app_code() -> Result:
	"""Reads what the last code scan found; the scan itself runs just before the checks."""
	from frappe_defender.code_scan import summary

	info = summary()
	c = info["counts"]
	serious = c["Critical"] + c["High"]
	apps = ", ".join(info["apps"]) or "none"
	if not info["apps"]:
		detail = "No custom apps to scan."
	elif not info["open"]:
		detail = f"No open findings in {apps}."
	else:
		detail = (
			f"{info['open']} open findings in {apps}: {c['Critical']} critical, {c['High']} high, "
			f"{c['Medium']} medium, {c['Low']} low."
		)
	return Result(
		"Custom app code",
		"App code",
		"Fail" if serious else ("Warn" if c["Medium"] else "Pass"),
		"High",
		detail,
		"Open App code in Frappe Defender: each finding shows the line, why it is risky and how to fix it.",
		"/defender/code",
	)


# ------------------------------------------------------------------ Scoring


def run_all(on_result: Callable[[Result], None] | None = None) -> list[Result]:
	"""Run every check in order. ``on_result`` is told about each one as it finishes."""
	results = []
	for fn in CHECKS:
		try:
			result = fn()
		except Exception:
			frappe.log_error(f"Frappe Defender check failed: {fn.__name__}")
			result = Result(fn.__name__, "Monitoring", "Warn", "Low", "This check could not run.")
		results.append(result)
		if on_result:
			on_result(result)
	return results


def score(results: list[Result]) -> int:
	total = sum(WEIGHT[r.severity] for r in results)
	if not total:
		return 100
	earned = sum(WEIGHT[r.severity] * CREDIT[r.status] for r in results)
	return round(100 * earned / total)


def rating(results: list[Result], value: int) -> str:
	critical_fail = any(r.status == "Fail" and r.severity == "Critical" for r in results)
	if critical_fail or value < 60:
		return "At Risk"
	if value < 85:
		return "Needs Attention"
	return "Good"
