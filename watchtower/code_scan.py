"""Reads the Python code of the custom apps on this site and points at the patterns behind most
Frappe app vulnerabilities: SQL built from strings, API methods anyone can call, methods that skip
permissions without checking who is calling, code run from request data, whole documents taken
from the request, requests to a caller's URL, and secrets written into the code.

A finding is something for a person to look at, not proof of a hole: each one says why the
pattern is risky and how to write it safely. The scan only reads files; it never imports or runs
an app's code, and it never stores a secret it finds (the value is masked).
"""

import ast
import hashlib
import os
import re
from dataclasses import asdict, dataclass, field

import frappe
from frappe.utils import cint, now_datetime

FINDING = "App Code Finding"
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
SKIP_DIRS = {"tests", "test", "node_modules", "patches", "public", "__pycache__", "migrations", ".git"}
# Apps Frappe itself makes are reviewed by Frappe's own security team; scan them only when asked.
FRAPPE_PUBLISHERS = ("frappe technologies",)

PERMISSION_CALLS = {
	"only_for",
	"has_permission",
	"check_permission",
	"get_roles",
	"is_system_manager",
	"has_role",
	"throw_permission_error",
	"validate_permission",
	"raise_if_no_permission",
}
WRITE_CALLS = {"insert", "save", "submit", "cancel", "delete", "delete_doc", "set_value", "db_set", "rename_doc"}
RUN_CALLS = {"eval", "exec", "safe_eval", "system", "popen", "run", "call", "check_output", "Popen"}
FETCH_CALLS = {"get", "post", "put", "request", "urlopen", "make_get_request", "make_post_request"}
SECRET_NAME = re.compile(r"(api_?key|secret|passw(or)?d|token|private_?key|client_?secret)", re.I)
SECRET_VALUE = re.compile(
	r"(sk_live_[0-9a-zA-Z]{16,}|AKIA[0-9A-Z]{16}|ghp_[0-9A-Za-z]{30,}|xox[abps]-[0-9A-Za-z-]{20,}|AIza[0-9A-Za-z_-]{35})"
)
VALUES_NOTE = "Values are passed separately; check that only fixed text is pasted into the SQL"
PLACEHOLDER = re.compile(r"^(x+|\*+|your[_ -]|changeme|example|test|dummy|<|\{)", re.I)

RULES = {
	"sql-injection": {
		"title": "SQL built from strings",
		"why": "Values are pasted into the SQL text. If any of them comes from a request, a caller can change the query: read other records, skip permissions or damage data.",
		"fix": "Pass values as parameters: frappe.db.sql('... where name = %(name)s', {'name': name}). Or use frappe.get_all / frappe.qb, which escape for you.",
	},
	"guest-api": {
		"title": "Method open to signed-out visitors",
		"why": "allow_guest=True means anyone on the internet can call this method, without an account.",
		"fix": "Remove allow_guest unless the method must work for visitors. If it must, check every argument, never skip permissions, and rate-limit it (@rate_limit).",
	},
	"missing-permission-check": {
		"title": "Skips permissions without checking the caller",
		"why": "Whoever can call this method acts with ignore_permissions, so they can read or change records their role does not allow. Without a check, that can be any signed-in user, even a website user.",
		"fix": "Check first: frappe.only_for('Role'), doc.check_permission('write') or frappe.has_permission(...). Then drop ignore_permissions if you can.",
	},
	"code-from-input": {
		"title": "Runs code or commands",
		"why": "eval, exec or a shell command inside an API method. If the input reaches it, a caller can run anything on the server.",
		"fix": "Never run code or commands built from request data. Map the allowed actions to functions instead, and pass arguments as a list to subprocess, never a shell string.",
	},
	"mass-assignment": {
		"title": "Whole document taken from the request",
		"why": "frappe.get_doc(data) with the caller's data lets them set any field, including ones the form never shows (owner, status, amounts, roles).",
		"fix": "Build the document yourself and copy only the fields you expect: doc = frappe.new_doc('X'); doc.field = data.get('field').",
	},
	"ssrf": {
		"title": "Fetches a URL the caller chooses",
		"why": "The server requests a URL taken from the arguments. A caller can make it reach internal services (cloud metadata, Redis, the database) and read the answer.",
		"fix": "Only fetch URLs on an allow-list of hosts you control, and never pass the caller's URL straight through.",
	},
	"hardcoded-secret": {
		"title": "Secret written into the code",
		"why": "Anyone who can read the app's code, on GitHub or the server, can use this key or password.",
		"fix": "Rotate the key now, then read it from site_config.json (frappe.conf) or a Password field instead.",
	},
}


@dataclass
class Finding:
	app: str
	rule: str
	severity: str
	path: str
	line: int
	function: str = ""
	snippet: str = ""
	detail: str = ""
	fingerprint: str = field(default="")

	def __post_init__(self):
		raw = "|".join((self.app, self.rule, self.path, self.function, re.sub(r"\s+", " ", self.snippet)))
		self.fingerprint = hashlib.sha1(raw.encode()).hexdigest()


# ------------------------------------------------------------------ Reading code


def _attr_name(node) -> str:
	if isinstance(node, ast.Attribute):
		return node.attr
	if isinstance(node, ast.Name):
		return node.id
	return ""


def _dotted(node) -> str:
	parts = []
	while isinstance(node, ast.Attribute):
		parts.append(node.attr)
		node = node.value
	if isinstance(node, ast.Name):
		parts.append(node.id)
	return ".".join(reversed(parts))


def _whitelist(fn) -> ast.AST | None:
	for d in fn.decorator_list:
		target = d.func if isinstance(d, ast.Call) else d
		if _attr_name(target) == "whitelist":
			return d
	return None


def _is_guest(decorator) -> bool:
	return isinstance(decorator, ast.Call) and any(
		k.arg == "allow_guest" and isinstance(k.value, ast.Constant) and k.value.value for k in decorator.keywords
	)


def _names_in(node) -> set[str]:
	return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _from_request(node, params: set[str]) -> bool:
	"""True when the expression uses a function argument or the raw request."""
	if _names_in(node) & params:
		return True
	return any(_dotted(n).endswith(("form_dict", "request.args", "request.data", "request.json")) for n in ast.walk(node))


def _whole_doc_from_request(arg, params: set[str]) -> bool:
	"""get_doc(data), get_doc(frappe.form_dict) or get_doc(frappe.parse_json(data)), not get_doc("DocType", name)."""
	if isinstance(arg, ast.Call) and _attr_name(arg.func) in ("parse_json", "loads", "_dict"):
		arg = arg.args[0] if arg.args else arg
	if not isinstance(arg, (ast.Name, ast.Attribute)):
		return False
	return bool(_names_in(arg) & params) or _dotted(arg).endswith("form_dict")


def _sql_text(arg) -> ast.AST | None:
	"""The parts pasted into an SQL string, or None when the SQL is a constant or parameterised."""
	if isinstance(arg, ast.JoinedStr):
		values = [v.value for v in arg.values if isinstance(v, ast.FormattedValue)]
		return ast.Tuple(elts=values) if values else None
	if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Mod, ast.Add)):
		return arg.right if isinstance(arg.op, ast.Mod) else arg
	if isinstance(arg, ast.Call) and _attr_name(arg.func) == "format":
		return ast.Tuple(elts=list(arg.args) + [k.value for k in arg.keywords])
	return None


def _mask(line: str) -> str:
	line = SECRET_VALUE.sub(lambda m: m.group(0)[:4] + "…", line)
	return re.sub(r"""(["'])([^"']{4})[^"']{4,}\1""", r"\1\2…\1", line) if SECRET_NAME.search(line) else line


def scan_source(source: str, app: str, path: str) -> list[Finding]:
	try:
		tree = ast.parse(source)
	except SyntaxError:
		return []
	lines = source.splitlines()
	found: list[Finding] = []

	def add(rule, severity, node, function="", detail="", secret=False):
		text = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else ""
		found.append(
			Finding(app, rule, severity, path, node.lineno, function, (_mask(text) if secret else text)[:240], detail)
		)

	functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
	inside = {}
	for fn in functions:
		for n in ast.walk(fn):
			inside.setdefault(id(n), fn)

	for fn in functions:
		decorator = _whitelist(fn)
		if decorator is None:
			continue
		params = {a.arg for a in fn.args.args + fn.args.kwonlyargs} - {"self"}
		if fn.args.kwarg:
			params.add(fn.args.kwarg.arg)
		calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
		called = {_attr_name(c.func) for c in calls}
		source_of_fn = ast.unparse(fn)
		skips_perms = "ignore_permissions" in source_of_fn
		checks = bool(called & PERMISSION_CALLS)
		writes = bool(called & WRITE_CALLS) or any(
			_attr_name(c.func) == "sql" and re.search(r"\b(insert|update|delete)\b", ast.unparse(c)[:200], re.I) for c in calls
		)
		name = fn.name

		if _is_guest(decorator):
			severity = "High" if (writes or skips_perms) else "Low"
			detail = "It writes data" + (" and skips permissions" if skips_perms else "") if severity == "High" else "Read-only"
			add("guest-api", severity, fn, name, detail)
		elif skips_perms and not checks:
			if fn.args.args and fn.args.args[0].arg == "self":
				# A whitelisted document method: Frappe checks read permission on the document first.
				add(
					"missing-permission-check",
					"Medium",
					fn,
					name,
					"Frappe checks read permission on the document first, so anyone who can read it can run this",
				)
			else:
				add("missing-permission-check", "High", fn, name)

		for c in calls:
			what = _attr_name(c.func)
			args = list(c.args) + [k.value for k in c.keywords]
			if what in RUN_CALLS and (
				what in ("eval", "exec", "safe_eval") or _dotted(c.func).startswith(("os.", "subprocess."))
			):
				tainted = any(_from_request(a, params) for a in args)
				add("code-from-input", "Critical" if tainted else "High", c, name, "Uses the method's arguments" if tainted else "")
			elif what == "get_doc" and c.args and _whole_doc_from_request(c.args[0], params):
				add("mass-assignment", "High" if skips_perms else "Medium", c, name)
			elif what in FETCH_CALLS and _dotted(c.func).split(".")[0] in ("requests", "urllib", "frappe", "httpx") and c.args:
				if _from_request(c.args[0], params) and _dotted(c.func) not in ("frappe.get", "frappe.form_dict.get"):
					add("ssrf", "High", c, name)

	for c in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
		if _attr_name(c.func) in ("sql", "sql_list", "multisql") and c.args:
			pasted = _sql_text(c.args[0])
			if pasted is None:
				continue
			fn = inside.get(id(c))
			in_api = fn is not None and _whitelist(fn) is not None
			params = {a.arg for a in fn.args.args + fn.args.kwonlyargs} - {"self"} if fn else set()
			# Values passed separately (%(name)s) and only fixed text pasted in is the usual safe way
			# to build a WHERE clause, so it is a reminder to check, not an alarm.
			has_values = len(c.args) > 1 or any(k.arg == "values" for k in c.keywords)
			if in_api and _names_in(pasted) & params:
				severity, detail = "Critical", "The method's own arguments go into the SQL"
			elif in_api:
				severity, detail = ("Medium", VALUES_NOTE) if has_values else ("High", "Inside an API method")
			else:
				severity, detail = ("Low", VALUES_NOTE) if has_values else ("Medium", "")
			add("sql-injection", severity, c, fn.name if fn else "", detail)

	for node in ast.walk(tree):
		if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
			value = node.value.value
			for target in node.targets:
				if (
					SECRET_NAME.search(_attr_name(target) or "")
					and len(value) >= 12
					and " " not in value
					and not PLACEHOLDER.search(value)
				):
					fn = inside.get(id(node))
					add("hardcoded-secret", "High", node, fn.name if fn else "", secret=True)
		elif isinstance(node, ast.Constant) and isinstance(node.value, str) and SECRET_VALUE.search(node.value):
			fn = inside.get(id(node))
			add("hardcoded-secret", "Critical", node, fn.name if fn else "", "Looks like a live provider key", secret=True)

	# One finding per rule and line, the most severe.
	unique = {}
	for f in sorted(found, key=lambda f: SEVERITY_ORDER[f.severity]):
		unique.setdefault((f.rule, f.line), f)
	return list(unique.values())


def scan_app(app: str) -> list[Finding]:
	root = frappe.get_app_path(app)
	base = os.path.dirname(root)
	findings = []
	for folder, dirs, files in os.walk(root):
		dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
		for name in files:
			if not name.endswith(".py") or name.startswith("test_"):
				continue
			full = os.path.join(folder, name)
			try:
				with open(full, encoding="utf-8") as fh:
					source = fh.read()
			except (OSError, UnicodeDecodeError):
				continue
			findings += scan_source(source, app, os.path.relpath(full, base))
	return findings


# ------------------------------------------------------------------ Which apps


def apps_to_scan() -> list[str]:
	from watchtower.utils import get_settings

	include_frappe = cint(get_settings().get("code_scan_frappe_apps"))
	apps = []
	for app in frappe.get_installed_apps():
		if app == "frappe":
			continue
		publisher = " ".join(frappe.get_hooks("app_publisher", app_name=app) or []).lower()
		if not include_frappe and any(p in publisher for p in FRAPPE_PUBLISHERS):
			continue
		apps.append(app)
	return apps


# ------------------------------------------------------------------ Keeping findings


def run(alert_new: bool = True) -> dict:
	"""Scan every custom app and bring the App Code Findings up to date.

	Findings that are gone are marked Fixed. New ones raise one alert, except on the very first
	scan, which only records what is already there.
	"""
	from watchtower.utils import get_settings

	settings = get_settings()
	first_scan = not settings.get("code_scanned_on")
	apps = apps_to_scan()
	now = now_datetime()
	seen, new = set(), []
	existing = {
		r.fingerprint: r
		for r in frappe.get_all(FINDING, fields=["name", "fingerprint", "status", "app"], filters={"app": ["in", apps or [""]]})
	}
	for app in apps:
		try:
			findings = scan_app(app)
		except Exception:
			frappe.log_error(title=f"Watchtower could not scan {app}")
			continue
		for f in findings:
			seen.add(f.fingerprint)
			row = existing.get(f.fingerprint)
			values = {**asdict(f), "last_seen": now}
			if row:
				if row.status == "Fixed":
					values.update(status="Open", fixed_on=None)
				frappe.db.set_value(FINDING, row.name, values, update_modified=False)
			else:
				doc = frappe.get_doc({"doctype": FINDING, **values, "status": "Open", "first_seen": now})
				doc.insert(ignore_permissions=True)
				new.append(doc)
	for fingerprint, row in existing.items():
		if fingerprint not in seen and row.status == "Open":
			frappe.db.set_value(FINDING, row.name, {"status": "Fixed", "fixed_on": now}, update_modified=False)

	frappe.db.set_single_value("Watchtower Settings", "code_scanned_on", now)
	if new and alert_new and not first_scan:
		_alert(new)
	return summary(apps)


def summary(apps: list[str] | None = None) -> dict:
	rows = frappe.get_all(FINDING, filters={"status": "Open"}, fields=["severity", "rule", "app"])
	counts = {s: sum(r.severity == s for r in rows) for s in SEVERITY_ORDER}
	return {
		"apps": apps if apps is not None else apps_to_scan(),
		"open": len(rows),
		"counts": counts,
		"guest": sum(r.rule == "guest-api" for r in rows),
	}


def _alert(new: list) -> None:
	from watchtower.alerts import raise_alert

	new.sort(key=lambda f: SEVERITY_ORDER[f.severity])
	worst = new[0]
	serious = [f for f in new if f.severity in ("Critical", "High")]
	guest = [f for f in new if f.rule == "guest-api"]
	if len(new) == 1:
		subject = f"{RULES[worst.rule]['title']} in {worst.app}: {worst.path}:{worst.line}"
	elif guest and not serious:
		subject = f"{len(guest)} new methods open to signed-out visitors in {', '.join(sorted({f.app for f in guest}))}"
	else:
		subject = f"{len(new)} new risky code findings in {', '.join(sorted({f.app for f in new}))}"
	lines = ["A deploy or update added code Watchtower flags. Open App code in Watchtower for how to fix each one.", ""]
	lines += [f"- {f.severity}: {RULES[f.rule]['title']}, {f.path}:{f.line}" + (f" ({f.function})" if f.function else "") for f in new[:20]]
	raise_alert(
		"App Code",
		"Critical" if worst.severity == "Critical" else "High" if serious else "Medium",
		subject,
		"\n".join(lines),
		reference_doctype=FINDING,
		reference_name=worst.name,
	)


def after_migrate():
	"""Every deploy runs migrate: scan again, in the background, so new code is caught the same day."""
	frappe.enqueue("watchtower.code_scan.run", queue="long", enqueue_after_commit=True)


# ------------------------------------------------------------------ API for the app page


@frappe.whitelist(methods=["GET"])
def get_findings() -> dict:
	frappe.only_for("System Manager")
	rows = frappe.get_all(
		FINDING,
		fields=["name", "app", "rule", "severity", "status", "path", "line", "function", "snippet", "detail", "first_seen", "fixed_on"],
		limit=2000,
	)
	rows.sort(key=lambda r: (r.status != "Open", SEVERITY_ORDER.get(r.severity, 9), r.app, r.path, r.line))
	from watchtower.utils import get_settings

	return {
		"findings": rows,
		"rules": RULES,
		"apps": apps_to_scan(),
		"scanned_on": get_settings().get("code_scanned_on"),
	}


@frappe.whitelist(methods=["POST"])
def set_status(name: str, status: str) -> str:
	"""Ignore a finding you have checked and accept, or open it again."""
	frappe.only_for("System Manager")
	if status not in ("Open", "Ignored"):
		frappe.throw(frappe._("A finding can be Open or Ignored."))
	frappe.db.set_value(FINDING, name, "status", status)
	return status


@frappe.whitelist(methods=["POST"])
def scan_code() -> dict:
	"""Scan the custom apps now, from the App code page."""
	frappe.only_for("System Manager")
	return run()
