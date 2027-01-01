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
QUIET_RULES = {"raw-sql", "missing-type-hints"}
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
WRITE_CALLS = {
	"insert",
	"save",
	"submit",
	"cancel",
	"delete",
	"delete_doc",
	"set_value",
	"db_set",
	"rename_doc",
}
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
		"fix": "Frappe recommends frappe.get_list (it applies the caller's permissions) or frappe.get_all for reads, and frappe.qb for joins and totals, e.g. si = frappe.qb.DocType('Sales Invoice'); frappe.qb.from_(si).select(si.name).where(si.customer == customer).run(): they pass values safely. If the SQL must stay, pass values as parameters: frappe.db.sql('... where name = %(name)s', {'name': name}). Give whitelisted arguments type hints (name: str) so Frappe rejects a list or dict.",
	},
	"guest-api": {
		"title": "Method open to signed-out visitors",
		"why": "allow_guest=True means anyone on the internet can call this method, without an account.",
		"fix": "Remove allow_guest unless the method must work for visitors. If it must, check every argument, never skip permissions, and rate-limit it (@rate_limit).",
	},
	"missing-permission-check": {
		"title": "Skips permissions without checking the caller",
		"why": "Whoever can call this method acts with ignore_permissions, so they can read or change records their role does not allow. Without a check, that can be any signed-in user, even a website user.",
		"fix": "Check the caller first: frappe.has_permission('DocType', 'write', name, throw=True), doc.check_permission('write'), or frappe.only_for('Role'). Then drop ignore_permissions, and read with frappe.get_list instead of frappe.get_all(ignore_permissions=True).",
	},
	"raw-sql-in-api": {
		"title": "Raw SQL in an API method",
		"why": "frappe.db.sql never checks permissions. Whoever can call this method gets what the query selects, whatever their role allows.",
		"fix": "Frappe recommends frappe.get_list for reads, which applies the caller's permissions, or frappe.qb.get_query(..., ignore_permissions=False) for bigger queries. If the SQL stays, check the caller first with frappe.has_permission or frappe.only_for.",
	},
	"raw-sql": {
		"title": "Raw SQL instead of the Frappe ORM",
		"why": "Frappe asks apps not to use frappe.db.sql. Raw SQL skips permissions, is easy to make injectable later, and breaks on PostgreSQL. This one is not a hole today: values are fixed or passed separately.",
		"fix": "Reads: frappe.get_all, or frappe.get_list when a user's permissions should apply, or frappe.db.get_value for one value. Writes: frappe.db.set_value, frappe.db.delete, or doc.save(). Joins and totals: frappe.qb, e.g. si = frappe.qb.DocType('Sales Invoice'); frappe.qb.from_(si).select(si.name).where(si.customer == customer).run().",
	},
	"missing-type-hints": {
		"title": "API method arguments without type hints",
		"why": 'Frappe checks type hints on whitelisted methods. Without them a caller can send a list or dict where text is expected, which can widen a filter (name=["!=", ""]) or reach code that assumes a string.',
		"fix": "Add a hint to every argument: def get_status(order: str, limit: int = 20). Frappe rejects calls whose values do not match.",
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
	# Who can call the code (internet, signed-in, readers, none), and the method path to block.
	# Neither is part of the fingerprint: they describe the finding, they do not identify it.
	reach: str = "none"
	method: str = ""

	def __post_init__(self):
		raw = "|".join((self.app, self.rule, self.path, self.function, re.sub(r"\s+", " ", self.snippet)))
		self.fingerprint = hashlib.sha1(raw.encode()).hexdigest()


# Frappe's coding guidelines each rule checks, so the App code page can show which ones an app
# follows. Sources: the ERPNext Code Security Guidelines and the Frappe database API docs.
SECURITY_GUIDE = "https://github.com/frappe/erpnext/wiki/Code-Security-Guidelines"
DATABASE_GUIDE = "https://docs.frappe.io/framework/user/en/api/database"
GUIDELINES = [
	{
		"id": "orm",
		"title": "Use the ORM, not raw SQL",
		"text": "frappe.get_list, get_all, db.get_value, db.set_value and frappe.qb instead of frappe.db.sql. If SQL stays, pass values as parameters.",
		"rules": ["sql-injection", "raw-sql-in-api", "raw-sql"],
		"source": DATABASE_GUIDE,
	},
	{
		"id": "permissions",
		"title": "Check permissions, never skip them",
		"text": "frappe.has_permission, doc.check_permission or frappe.only_for before any ignore_permissions, and frappe.get_list for what users read.",
		"rules": ["missing-permission-check"],
		"source": SECURITY_GUIDE,
	},
	{
		"id": "guest",
		"title": "Open methods to guests only when needed",
		"text": "allow_guest=True only for methods visitors must call, with every argument checked and a rate limit.",
		"rules": ["guest-api"],
		"source": SECURITY_GUIDE,
	},
	{
		"id": "types",
		"title": "Type-hint whitelisted arguments",
		"text": "Frappe checks the hints, so a caller cannot send a list or dict where text is expected.",
		"rules": ["missing-type-hints"],
		"source": SECURITY_GUIDE,
	},
	{
		"id": "code",
		"title": "Never run code from a request",
		"text": "No eval, exec or shell commands on request data. frappe.safe_eval only with fixed globals.",
		"rules": ["code-from-input"],
		"source": SECURITY_GUIDE,
	},
	{
		"id": "documents",
		"title": "Build documents field by field",
		"text": "frappe.new_doc and set the fields you expect, instead of frappe.get_doc(request data).",
		"rules": ["mass-assignment"],
		"source": SECURITY_GUIDE,
	},
	{
		"id": "urls",
		"title": "Fetch only URLs you trust",
		"text": "Check the host against an allow-list before the server requests a URL from the caller.",
		"rules": ["ssrf"],
		"source": SECURITY_GUIDE,
	},
	{
		"id": "secrets",
		"title": "Keep secrets out of the code",
		"text": "Keys and passwords go in site_config.json (frappe.conf) or Password fields.",
		"rules": ["hardcoded-secret"],
		"source": SECURITY_GUIDE,
	},
]
GUIDELINE_OF = {rule: g for g in GUIDELINES for rule in g["rules"]}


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
		k.arg == "allow_guest" and isinstance(k.value, ast.Constant) and k.value.value
		for k in decorator.keywords
	)


def _names_in(node) -> set[str]:
	return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _from_request(node, params: set[str]) -> bool:
	"""True when the expression uses a function argument or the raw request."""
	if _names_in(node) & params:
		return True
	return any(
		_dotted(n).endswith(("form_dict", "request.args", "request.data", "request.json"))
		for n in ast.walk(node)
	)


def _sql_kind(query) -> str:
	verb = re.match(r"\s*(\w+)", query).group(1).lower() if isinstance(query, str) and query.strip() else ""
	return {
		"select": "A read: frappe.get_all, frappe.get_list or frappe.db.get_value",
		"update": "An update: frappe.db.set_value",
		"delete": "A delete: frappe.db.delete",
		"insert": "An insert: frappe.get_doc({...}).insert() or frappe.qb.into()",
	}.get(verb, "Frappe recommends frappe.qb")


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
	return scan_file(source, app, path)[0]


def _module(path: str) -> str:
	"""leaky_app/api.py -> leaky_app.api, leaky_app/api/__init__.py -> leaky_app.api"""
	module = path[:-3].replace(os.sep, ".").replace("/", ".")
	return module[: -len(".__init__")] if module.endswith(".__init__") else module


def scan_file(source: str, app: str, path: str) -> tuple[list[Finding], int]:
	"""The findings in one file, and how many API methods it has."""
	try:
		tree = ast.parse(source)
	except SyntaxError:
		return [], 0
	lines = source.splitlines()
	found: list[Finding] = []

	def add(rule, severity, node, function="", detail="", secret=False):
		text = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else ""
		found.append(
			Finding(
				app,
				rule,
				severity,
				path,
				node.lineno,
				function,
				(_mask(text) if secret else text)[:240],
				detail,
			)
		)

	functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
	inside = {}
	for fn in functions:
		for n in ast.walk(fn):
			inside.setdefault(id(n), fn)

	# Who can call each API method. Module-level functions are called at /api/method/<path>
	# and can be blocked; document methods run through run_doc_method after a read check.
	top_level = {id(n) for n in tree.body}
	reach_of: dict[str, tuple[str, str]] = {}
	api_count = 0
	for fn in functions:
		decorator = _whitelist(fn)
		if decorator is None:
			continue
		api_count += 1
		if fn.args.args and fn.args.args[0].arg == "self":
			reach_of[fn.name] = ("readers", "")
		else:
			method = f"{_module(path)}.{fn.name}" if id(fn) in top_level else ""
			reach_of[fn.name] = ("internet" if _is_guest(decorator) else "signed-in", method)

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
			_attr_name(c.func) == "sql"
			and re.search(r"\b(insert|update|delete)\b", ast.unparse(c)[:200], re.I)
			for c in calls
		)
		name = fn.name

		untyped = [
			a.arg for a in fn.args.args + fn.args.kwonlyargs if a.annotation is None and a.arg != "self"
		]
		if untyped:
			add("missing-type-hints", "Low", fn, name, "No hint on " + ", ".join(untyped))

		if _is_guest(decorator):
			severity = "High" if (writes or skips_perms) else "Low"
			detail = (
				"It writes data" + (" and skips permissions" if skips_perms else "")
				if severity == "High"
				else "Read-only"
			)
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
				add(
					"code-from-input",
					"Critical" if tainted else "High",
					c,
					name,
					"Uses the method's arguments" if tainted else "",
				)
			elif what == "get_doc" and c.args and _whole_doc_from_request(c.args[0], params):
				add("mass-assignment", "High" if skips_perms else "Medium", c, name)
			elif (
				what in FETCH_CALLS
				and _dotted(c.func).split(".")[0] in ("requests", "urllib", "frappe", "httpx")
				and c.args
			):
				if _from_request(c.args[0], params) and _dotted(c.func) not in (
					"frappe.get",
					"frappe.form_dict.get",
				):
					add("ssrf", "High", c, name)

	for c in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
		if _attr_name(c.func) in ("sql", "sql_list", "multisql") and c.args:
			pasted = _sql_text(c.args[0])
			fn = inside.get(id(c))
			in_api = fn is not None and _whitelist(fn) is not None
			if pasted is None:
				# Safe from injection, but raw SQL skips permissions: Frappe recommends get_list.
				query = c.args[0].value if isinstance(c.args[0], ast.Constant) else ""
				checked = (
					any(
						_attr_name(n.func) in PERMISSION_CALLS
						for n in ast.walk(fn)
						if isinstance(n, ast.Call)
					)
					if fn
					else True
				)
				if (
					in_api
					and isinstance(query, str)
					and re.match(r"\s*select\b", query, re.I)
					and not checked
				):
					guest = _is_guest(_whitelist(fn))
					add(
						"raw-sql-in-api",
						"Medium" if guest else "Low",
						c,
						fn.name,
						"Open to signed-out visitors" if guest else "Callers see every row the query selects",
					)
				elif _dotted(c.func).endswith(("db.sql", "db.sql_list", "db.multisql")):
					# Not a hole, but Frappe asks apps to use the ORM: it checks permissions when
					# asked, escapes values and works on every database.
					add("raw-sql", "Low", c, fn.name if fn else "", _sql_kind(query))
				continue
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
		if (
			isinstance(node, ast.Assign)
			and isinstance(node.value, ast.Constant)
			and isinstance(node.value.value, str)
		):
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
		elif (
			isinstance(node, ast.Constant) and isinstance(node.value, str) and SECRET_VALUE.search(node.value)
		):
			fn = inside.get(id(node))
			add(
				"hardcoded-secret",
				"Critical",
				node,
				fn.name if fn else "",
				"Looks like a live provider key",
				secret=True,
			)

	# One finding per rule and line, the most severe.
	unique = {}
	for f in sorted(found, key=lambda f: SEVERITY_ORDER[f.severity]):
		unique.setdefault((f.rule, f.line), f)
	for f in unique.values():
		f.reach, f.method = reach_of.get(f.function, ("none", ""))
	return list(unique.values()), api_count


def scan_app(app: str, on_file=None) -> list[Finding]:
	"""``on_file(app, path, api_methods, findings)`` is told about each file as it is read."""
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
			except OSError, UnicodeDecodeError:
				continue
			rel = os.path.relpath(full, base)
			found, api_count = scan_file(source, app, rel)
			findings += found
			if on_file:
				on_file(app, rel, api_count, found)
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


def run(alert_new: bool = True, on_file=None) -> dict:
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
		for r in frappe.get_all(
			FINDING, fields=["name", "fingerprint", "status", "app"], filters={"app": ["in", apps or [""]]}
		)
	}
	for app in apps:
		try:
			findings = scan_app(app, on_file=on_file)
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
			frappe.db.set_value(
				FINDING, row.name, {"status": "Fixed", "fixed_on": now}, update_modified=False
			)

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

	new = [f for f in new if f.rule not in QUIET_RULES]  # guidance, not holes: listed, not alerted
	if not new:
		return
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
	lines = [
		"A deploy or update added code Watchtower flags. Open App code in Watchtower for how to fix each one.",
		"",
	]
	lines += [
		f"- {f.severity}: {RULES[f.rule]['title']}, {f.path}:{f.line}"
		+ (f" ({f.function})" if f.function else "")
		for f in new[:20]
	]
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


# ------------------------------------------------------------------ What a finding means

IMPACT = {
	"sql-injection": "Read any table (user emails, password hashes, API keys) or change and delete data.",
	"guest-api": "Call the method without an account, as often as they like.",
	"missing-permission-check": "Read or change records their role does not allow.",
	"raw-sql-in-api": "Read records their role does not allow, through this method's query.",
	"raw-sql": "Nothing today: the values are fixed or passed separately. Moving to the ORM keeps it safe as the code changes, and lets Frappe apply permissions.",
	"missing-type-hints": "Send a list or dict where text is expected, to widen a filter or confuse the code.",
	"code-from-input": "Run any command on the server: read site_config.json, the database password and every file.",
	"mass-assignment": "Set any field on the document, including owner, status, amounts and roles.",
	"ssrf": "Make the server call internal addresses (cloud metadata, Redis, the database) and read the reply.",
	"hardcoded-secret": "Use the key or password from anywhere, without touching this site.",
}


def guideline_counts(open_rows: list | None = None) -> list[dict]:
	"""Each Frappe guideline with how many open findings break it (0 means followed)."""
	if open_rows is None:
		open_rows = frappe.get_all(FINDING, filters={"status": "Open"}, fields=["rule", "severity"])
	return [
		{
			**g,
			"open": sum(r.rule in g["rules"] for r in open_rows),
			"serious": sum(r.rule in g["rules"] and r.severity in ("Critical", "High") for r in open_rows),
		}
		for g in GUIDELINES
	]


def _impact(rule: str, reach: str) -> str:
	who = {
		"internet": "Anyone on the internet",
		"signed-in": "Any signed-in user",
		"readers": "Anyone who can read the document",
	}
	impact = IMPACT.get(rule, "")
	if rule == "raw-sql":
		return impact
	if reach in who:
		return f"{who[reach]} can {impact[0].lower()}{impact[1:]}"
	return f"If request data reaches it, a caller could {impact[0].lower()}{impact[1:]}"


def _fix_lines(rule: str, lines: list[str], line: int, reach: str = "none") -> list[dict]:
	"""A suggested change, as diff rows, when the fix is mechanical. Otherwise empty: the rule's
	advice says what to do. SQL and permission fixes follow Frappe's guidance (see code_fix)."""
	if not 0 < line <= len(lines):
		return []
	if rule in (
		"sql-injection",
		"raw-sql-in-api",
		"raw-sql",
		"missing-permission-check",
		"missing-type-hints",
	):
		from watchtower.code_fix import suggest

		return suggest(rule, lines, line, reach)
	text = lines[line - 1]
	indent = re.match(r"\s*", text).group(0)

	def row(kind, value):
		return {"type": kind, "text": value}

	if rule == "guest-api":
		for i in range(line - 2, max(line - 6, -1), -1):
			if "allow_guest" in lines[i]:
				fixed = re.sub(r"allow_guest\s*=\s*True\s*,?\s*", "", lines[i]).replace(", )", ")")
				return [row("-", lines[i]), row("+", fixed)]
		return []
	if rule == "code-from-input" and re.search(r"\beval\(", text):
		return [
			row("-", text),
			row("+", re.sub(r"\beval\(", "ast.literal_eval(", text)),
			row(" ", indent + "# ast.literal_eval reads values (numbers, lists, dicts) and never runs code"),
		]
	if rule == "hardcoded-secret":
		match = re.match(r"(\s*)([\w.]+)\s*=\s*[\"'].*[\"']\s*$", text)
		if match:
			key = match.group(2).split(".")[-1].lower()
			return [
				row("-", _mask(text)),
				row("+", f'{match.group(1)}{match.group(2)} = frappe.conf.get("{key}")'),
			]
	return []


def _context(app: str, path: str, line: int, rule: str) -> tuple[list[dict], list[str]]:
	"""The lines around a finding, read from disk, and the whole file for the fix."""
	try:
		base = os.path.realpath(os.path.dirname(frappe.get_app_path(app)))
		full = os.path.realpath(os.path.join(base, path))
		if not full.startswith(base + os.sep) or not full.endswith(".py"):
			return [], []
		with open(full, encoding="utf-8") as fh:
			lines = fh.read().splitlines()
	except Exception:
		return [], []
	start, end = max(1, line - 4), min(len(lines), line + 4)
	shown = []
	for n in range(start, end + 1):
		text = lines[n - 1]
		if rule == "hardcoded-secret" or SECRET_VALUE.search(text):
			text = _mask(text)
		shown.append({"line": n, "text": text, "hit": n == line})
	return shown, lines


# ------------------------------------------------------------------ API for the app page


@frappe.whitelist(methods=["GET"])
def get_findings() -> dict:
	frappe.only_for("System Manager")
	rows = frappe.get_all(
		FINDING,
		fields=[
			"name",
			"app",
			"rule",
			"severity",
			"status",
			"path",
			"line",
			"function",
			"reach",
			"method",
			"snippet",
			"detail",
			"first_seen",
			"fixed_on",
		],
		limit=2000,
	)
	rows.sort(key=lambda r: (r.status != "Open", SEVERITY_ORDER.get(r.severity, 9), r.app, r.path, r.line))
	from watchtower.utils import get_settings

	blocked = set(frappe.get_all("Blocked Method", pluck="name"))
	for r in rows:
		r.blocked = bool(r.method and r.method in blocked)
	open_rows = [r for r in rows if r.status == "Open"]
	return {
		"findings": rows,
		"rules": RULES,
		"guidelines": guideline_counts(open_rows),
		"guideline_of": {rule: g["id"] for rule, g in GUIDELINE_OF.items()},
		"apps": apps_to_scan(),
		"scanned_on": get_settings().get("code_scanned_on"),
		"facts": {
			"open_to_internet": len(
				{
					r.method or r.name
					for r in open_rows
					if r.reach == "internet" and r.severity in ("Critical", "High")
				}
			),
			"serious": sum(r.severity in ("Critical", "High") for r in open_rows),
			"blocked": len(blocked),
			"stopped": frappe.db.count("API Attempt", {"stopped": 1}),
			"attempts": frappe.db.count("API Attempt"),
		},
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


@frappe.whitelist(methods=["GET"])
def get_finding(name: str) -> dict:
	"""Everything the finding page shows: who can reach it, what they could do, the code, a fix,
	and the calls Watchtower logged."""
	frappe.only_for("System Manager")
	f = frappe.get_doc(FINDING, name)
	context, lines = _context(f.app, f.path, cint(f.line), f.rule)
	blocked = (
		frappe.db.get_value("Blocked Method", f.method, ["blocked_by", "blocked_on"], as_dict=True)
		if f.method
		else None
	)
	attempts = (
		frappe.get_all(
			"API Attempt",
			filters={"method": f.method},
			fields=["name", "kind", "ip_address", "user", "signal", "payload", "stopped", "creation"],
			order_by="creation desc",
			limit=50,
		)
		if f.method
		else []
	)
	rule = RULES.get(f.rule, {})
	return {
		"finding": {
			k: f.get(k)
			for k in (
				"name",
				"app",
				"rule",
				"severity",
				"status",
				"path",
				"line",
				"function",
				"reach",
				"method",
				"snippet",
				"detail",
				"first_seen",
				"last_seen",
				"fixed_on",
			)
		},
		"rule": rule,
		"guideline": GUIDELINE_OF.get(f.rule),
		"impact": _impact(f.rule, f.reach or "none"),
		"endpoint": f"/api/method/{f.method}" if f.method else "",
		"context": context,
		"fix": _fix_lines(f.rule, lines, cint(f.line), f.reach or "none"),
		"blocked": blocked,
		"can_block": bool(f.method),
		"attempts": attempts,
		"attempt_count": frappe.db.count("API Attempt", {"method": f.method}) if f.method else 0,
	}


@frappe.whitelist(methods=["POST"])
def block_method(finding: str) -> dict:
	"""Refuse every call to this finding's API method, with 403, until it is unblocked."""
	frappe.only_for("System Manager")
	f = frappe.get_doc(FINDING, finding)
	if not f.method:
		frappe.throw(frappe._("Only a module-level API method can be blocked. Fix this one in the code."))
	if f.app == "watchtower" or not f.method.startswith(f"{f.app}."):
		frappe.throw(frappe._("Watchtower only blocks methods of the app the finding is in."))
	if not frappe.db.exists("Blocked Method", f.method):
		frappe.get_doc(
			{
				"doctype": "Blocked Method",
				"method": f.method,
				"app": f.app,
				"finding": f.name,
				"blocked_by": frappe.session.user,
				"blocked_on": now_datetime(),
			}
		).insert(ignore_permissions=True)
		f.add_comment("Info", frappe._("Blocked {0}: calls now get 403.").format(f.method))
	return {"blocked": True, "method": f.method}


@frappe.whitelist(methods=["POST"])
def unblock_method(method: str) -> dict:
	frappe.only_for("System Manager")
	if frappe.db.exists("Blocked Method", method):
		finding = frappe.db.get_value("Blocked Method", method, "finding")
		frappe.delete_doc("Blocked Method", method, ignore_permissions=True)
		if finding and frappe.db.exists(FINDING, finding):
			frappe.get_doc(FINDING, finding).add_comment("Info", frappe._("Unblocked {0}.").format(method))
	return {"blocked": False, "method": method}


@frappe.whitelist(methods=["POST"])
def scan_code_live() -> dict:
	"""Scan now, sending each file to the person's browser as it is read. The files with findings
	also come back in the reply, for a browser the realtime socket does not reach."""
	frappe.only_for("System Manager")
	user = frappe.session.user
	files, totals = [], {"files": 0, "methods": 0}

	def on_file(app, path, api_count, found):
		totals["files"] += 1
		totals["methods"] += api_count
		item = {
			"index": totals["files"] - 1,
			"app": app,
			"path": path,
			"methods": api_count,
			"findings": [
				{"rule": f.rule, "severity": f.severity, "line": f.line, "function": f.function}
				for f in found
			],
		}
		if found:
			files.append(item)
		frappe.publish_realtime("watchtower_code_scan", item, user=user)

	result = run(on_file=on_file)
	return {**result, **totals, "files_with_findings": files, "guidelines": guideline_counts()}
