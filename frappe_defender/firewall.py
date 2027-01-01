"""Watches calls to the custom apps' API methods as they arrive.

Two things happen here, in `before_request`:

- A method a System Manager blocked (from a finding on the App code page) is refused with 403
  "Blocked by Frappe Defender". The call is logged as an API Attempt and raises a Blocked Call alert.
- A call to a custom app method whose arguments look like an injection (SQL, Python code,
  template or path tricks) is logged and raises an Injection Attempt alert. It is not refused:
  blocking is always a person's choice, so a false alarm never breaks a working site.

Frappe's own methods are not inspected; the holes the code scan finds are in custom apps.
Nothing here may break a request: any error of its own is logged and the request goes ahead.
"""

import re

import frappe
from frappe import _
from frappe.utils import now_datetime

BLOCKED_KEY = "frappe_defender:blocked_methods"
APPS_KEY = "frappe_defender:custom_app_modules"
ALERT_EVERY = 10 * 60  # one alert per kind, method and IP every 10 minutes
LOG_LIMIT = 30  # attempts logged per method and IP in that window; the rest are only counted
EVENT = "frappe_defender_attempt"

SIGNALS = [
	("SQL injection", re.compile(r"'\s*(or|and)\s+['\"\d(]", re.I)),
	("SQL injection", re.compile(r"\bunion\b[\s\S]{0,40}\bselect\b", re.I)),
	("SQL injection", re.compile(r"\b(sleep|benchmark|pg_sleep)\s*\(\s*\d", re.I)),
	("SQL injection", re.compile(r"information_schema|\btab[A-Z][\w ]*`\s*(where|--)", re.I)),
	("SQL injection", re.compile(r"'\s*(--|#|;)", re.I)),
	("Python code", re.compile(r"__import__|__globals__|__builtins__|__subclasses__|__class__", re.I)),
	("Python code", re.compile(r"\b(os|subprocess)\s*\.\s*(system|popen|run|call|check_output)\b", re.I)),
	("Python code", re.compile(r"\b(eval|exec|compile)\s*\(", re.I)),
	("Template injection", re.compile(r"\{\{[^}]*(__|config|request|self)[^}]*\}\}|\{%", re.I)),
	("Path traversal", re.compile(r"(\.\./|\.\.\\){2,}|/etc/passwd|\\windows\\win\.ini", re.I)),
]
SECRET_KEYS = re.compile(r"pwd|pass|secret|token|key|otp|auth", re.I)


class BlockedByDefender(frappe.PermissionError):
	pass


def before_request():
	method = _called_method()
	if not method:
		return
	try:
		blocked = method in blocked_methods()
		signal = None if blocked else _injection(method)
	except Exception:
		frappe.log_error(title="Frappe Defender: request check failed (the request went ahead)")
		return

	if blocked:
		_record("Blocked Call", method, "Blocked method", stopped=True)
		raise BlockedByDefender(
			_("Blocked by Frappe Defender. A System Manager blocked this method until it is fixed.")
		)
	if signal:
		_record("Injection Attempt", method, signal, stopped=False)


# ------------------------------------------------------------------ What is being called


def _called_method() -> str | None:
	request = getattr(frappe.local, "request", None)
	if not request:
		return None
	path = request.path or ""
	for prefix in ("/api/method/", "/api/v1/method/", "/api/v2/method/"):
		if path.startswith(prefix):
			method = path[len(prefix) :].strip("/")
			# /api/v2/method/<doctype>/<method> runs a document method: not blockable by path.
			return method if "/" not in method else None
	return frappe.form_dict.get("cmd") or None


def blocked_methods() -> set[str]:
	cached = frappe.cache.get_value(BLOCKED_KEY)
	if cached is None:
		cached = (
			frappe.get_all("Blocked Method", pluck="name") if frappe.db.table_exists("Blocked Method") else []
		)
		frappe.cache.set_value(BLOCKED_KEY, cached)
	return set(cached)


def clear_cache():
	frappe.cache.delete_value(BLOCKED_KEY)


def _custom_modules() -> set[str]:
	cached = frappe.cache.get_value(APPS_KEY)
	if cached is None:
		from frappe_defender.code_scan import apps_to_scan

		cached = [a for a in apps_to_scan() if a != "frappe_defender"]
		frappe.cache.set_value(APPS_KEY, cached, expires_in_sec=300)
	return set(cached)


def _injection(method: str) -> str | None:
	from frappe_defender.utils import setting_on

	if method.split(".")[0] not in _custom_modules() or not setting_on("alert_on_injection"):
		return None
	for key, value in _values():
		if SECRET_KEYS.search(key):
			continue
		for name, pattern in SIGNALS:
			if pattern.search(value):
				return name
	return None


def _values():
	"""The request's string arguments, a few levels deep, without the huge ones."""
	stack = [("", dict(frappe.form_dict))]
	seen = 0
	while stack and seen < 200:
		prefix, item = stack.pop()
		if isinstance(item, dict):
			stack.extend((f"{prefix}.{k}" if prefix else str(k), v) for k, v in item.items() if k != "cmd")
		elif isinstance(item, (list, tuple)):
			stack.extend((prefix, v) for v in item[:50])
		elif isinstance(item, str):
			seen += 1
			yield prefix, item[:4000]


def _payload() -> str:
	parts = []
	for key, value in _values():
		value = "•••" if SECRET_KEYS.search(key) else value[:200]
		parts.append(f"{key}={value}")
	return " · ".join(parts)[:600]


# ------------------------------------------------------------------ Logging and alerting


def _record(kind: str, method: str, signal: str, stopped: bool):
	"""Log the attempt and raise an alert, and commit now: a blocked or failing request is rolled
	back, which would take the record of the attack with it."""
	try:
		ip = getattr(frappe.local, "request_ip", None) or ""
		user = frappe.session.user if frappe.session and frappe.session.user else "Guest"
		key = f"frappe_defender:attempt:{kind}:{method}:{ip}"
		count = frappe.cache.incrby(frappe.cache.make_key(key), 1)
		if count == 1:
			frappe.cache.expire_key(key, ALERT_EVERY)
		if count > LOG_LIMIT:
			return

		attempt = frappe.get_doc(
			{
				"doctype": "API Attempt",
				"kind": kind,
				"method": method,
				"ip_address": ip,
				"user": user if user != "Guest" and frappe.db.exists("User", user) else None,
				"signal": signal,
				"payload": _payload(),
				"stopped": int(stopped),
			}
		).insert(ignore_permissions=True)
		if count == 1:
			_alert(kind, method, signal, ip, user, attempt)
		_publish(attempt, user)
		frappe.db.commit()  # nosemgrep: the request may be refused or fail next, and roll back
	except Exception:
		frappe.db.rollback()
		frappe.log_error(title="Frappe Defender: could not record an API attempt")


def _alert(kind, method, signal, ip, user, attempt):
	from frappe_defender.alerts import raise_alert

	fn = method.rsplit(".", 1)[-1]
	who = "A signed-out visitor" if user == "Guest" else frappe.utils.get_user_display_id(user)
	finding = _worst_finding(method)
	if kind == "Blocked Call":
		severity = "High"
		subject = f"Blocked a call to {fn}() from {ip or 'an unknown IP'}"
		details = (
			f"{who} called {method}, which you blocked. Frappe Defender refused it with 403.\n"
			f"Request: {attempt.payload or 'no arguments'}\n\n"
			"Someone is trying this method. Deploy the fix from App code, then unblock it."
		)
	else:
		hits_hole = finding and finding.severity in ("Critical", "High")
		severity = "Critical" if hits_hole else "High"
		subject = f"{signal} attempt on {fn}() from {ip or 'an unknown IP'}"
		details = f"{who} sent what looks like {signal} to {method}.\nRequest: {attempt.payload}\n\n" + (
			f"This method has an open {finding.severity} finding ({finding.path}:{finding.line}), so the attack may work. "
			"Block the method now from App code."
			if hits_hole
			else "Frappe Defender did not stop the call. If the method is not needed, block it from App code."
		)
	raise_alert(
		kind,
		severity,
		subject,
		details,
		user=user if user != "Guest" else None,
		ip_address=ip,
		reference_doctype="App Code Finding" if finding else "API Attempt",
		reference_name=finding.name if finding else attempt.name,
	)


def _worst_finding(method: str):
	rows = frappe.get_all(
		"App Code Finding",
		filters={"method": method, "status": "Open"},
		fields=["name", "severity", "path", "line"],
	)
	order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
	return min(rows, key=lambda r: order.get(r.severity, 9)) if rows else None


def _publish(attempt, user):
	"""The finding page shows stopped attempts as they arrive."""
	from frappe_defender.live import system_managers

	message = {
		"name": attempt.name,
		"kind": attempt.kind,
		"method": attempt.method,
		"ip_address": attempt.ip_address,
		"who": "Signed-out visitor" if user == "Guest" else user,
		"signal": attempt.signal,
		"payload": attempt.payload,
		"stopped": attempt.stopped,
		"creation": str(now_datetime()),
	}
	for manager in system_managers():
		frappe.publish_realtime(EVENT, message, user=manager, after_commit=True)
