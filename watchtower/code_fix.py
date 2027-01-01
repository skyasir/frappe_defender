"""Suggested fixes for App Code findings, written the way Frappe recommends.

Frappe's guidance (the ERPNext Code Security Guidelines and the database API docs):

- Read with frappe.get_list, which applies the caller's permissions, or frappe.get_all, instead
  of raw SQL. Use frappe.qb for joins and totals. If raw SQL stays, pass values as parameters.
- Give whitelisted arguments type hints, so Frappe rejects a list or dict where text is expected.
- Check the caller with frappe.has_permission(..., throw=True) or doc.check_permission(), instead
  of skipping permissions.

A fix is only suggested when it can be written from the code itself. It is shown as diff rows
({"type": "-" | "+" | " ", "text": ...}) for a person to review, never applied.
"""

import ast
import re

MARK = "\x00{}\x00"
MARK_RE = re.compile(r"\x00(\d+)\x00")
SELECT = re.compile(
	r"^select\s+(?P<fields>.+?)\s+from\s+(?P<table>`[^`]+`|\w+)"
	r"(?:\s+where\s+(?P<where>.+?))?"
	r"(?:\s+order\s+by\s+(?P<order>[\w`.]+(?:\s+(?:asc|desc))?(?:\s*,\s*[\w`.]+(?:\s+(?:asc|desc))?)*))?"
	r"(?:\s+limit\s+(?P<limit>\d+))?\s*;?$",
	re.I | re.S,
)
UPDATE = re.compile(r"^update\s+(?P<table>`[^`]+`|\w+)\s+set\s+(?P<set>.+?)\s+where\s+(?P<where>.+)$", re.I)
DELETE = re.compile(r"^delete\s+from\s+(?P<table>`[^`]+`|\w+)(?:\s+where\s+(?P<where>.+))?$", re.I)
FIELD = re.compile(r"^`?(\w+)`?(?:\s+as\s+`?(\w+)`?)?$", re.I)
CONDITION = re.compile(r"^`?(\w+)`?\s*(=|!=|<>|>=|<=|>|<|not\s+like|like|not\s+in|in)\s*(.+)$", re.I)
WRITE_CALLS = {"set_value": "write", "delete_doc": "delete", "get_doc": "write", "db_set": "write"}


def suggest(rule: str, lines: list[str], line: int, reach: str = "none") -> list[dict]:
	try:
		tree = ast.parse("\n".join(lines))
	except SyntaxError:
		return []
	if rule in ("sql-injection", "raw-sql-in-api", "raw-sql"):
		return _sql(tree, lines, line, reach)
	if rule == "missing-permission-check":
		return _permission(tree, lines, line)
	if rule == "missing-type-hints":
		fn = _enclosing(tree, line)
		hinted = _type_hints(lines[fn.lineno - 1], fn, None) if fn else None
		return _diff(lines, {fn.lineno: [hinted]}) if hinted else []
	return []


# ------------------------------------------------------------------ Diffs


def _diff(
	lines: list[str], replace: dict[int, list[str]], insert: dict[int, list[str]] | None = None
) -> list[dict]:
	"""Diff rows for replacing whole lines (1-based) and inserting lines before a line, with the
	unchanged lines between nearby changes kept as context."""
	insert = insert or {}
	touched = sorted(set(replace) | set(insert))
	rows, last, i = [], None, 0
	while i < len(touched):
		n = touched[i]
		if last is not None and n > last + 1:
			gap = range(last + 1, n)
			if len(gap) <= 2:
				rows += [{"type": " ", "text": lines[g - 1]} for g in gap]
			else:
				rows.append({"type": " ", "text": "…"})
		rows += [{"type": "+", "text": t} for t in insert.get(n, [])]
		if n not in replace:
			rows.append({"type": " ", "text": lines[n - 1]})
			last, i = n, i + 1
			continue
		# A run of replaced lines reads as one change: all the old lines, then all the new ones.
		run = [n]
		while (
			i + len(run) < len(touched)
			and touched[i + len(run)] == run[-1] + 1
			and run[-1] + 1 in replace
			and run[-1] + 1 not in insert
		):
			run.append(run[-1] + 1)
		rows += [{"type": "-", "text": lines[r - 1]} for r in run]
		rows += [{"type": "+", "text": t} for r in run for t in replace[r]]
		last, i = run[-1], i + len(run)
	return rows


def _replace_node(lines: list[str], node: ast.AST, new: str) -> dict[int, list[str]]:
	"""Replace a node's source with new text, keeping what comes before and after it on its lines."""
	first, last = node.lineno, node.end_lineno
	before = lines[first - 1][: node.col_offset]
	after = lines[last - 1][node.end_col_offset :]
	new_lines = (before + new + after).split("\n")
	out = {first: new_lines}
	for n in range(first + 1, last + 1):
		out[n] = []
	return out


def _indent(text: str) -> str:
	return re.match(r"\s*", text).group(0)


def _enclosing(tree, line: int):
	best = None
	for node in ast.walk(tree):
		if (
			isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
			and node.lineno <= line <= node.end_lineno
		):
			if best is None or node.lineno > best.lineno:
				best = node
	return best


def _call_at(tree, line: int, names: set[str]):
	for node in ast.walk(tree):
		if isinstance(node, ast.Call) and node.lineno == line:
			func = node.func
			name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
			if name in names:
				return node
	return None


# ------------------------------------------------------------------ SQL


def _template(call: ast.Call) -> tuple[str, list[str]] | None:
	"""The SQL text with every value replaced by a marker, and each marker's Python expression."""
	if not call.args:
		return None
	arg, exprs = call.args[0], []
	has_values = len(call.args) > 1 or any(k.arg == "values" for k in call.keywords)
	if has_values and not isinstance(arg, ast.Constant):
		return None  # fixed SQL pieces pasted in, values passed separately: needs a person

	def mark(expr: str) -> str:
		exprs.append(expr)
		return MARK.format(len(exprs) - 1)

	if isinstance(arg, ast.JoinedStr):
		text = ""
		for part in arg.values:
			if isinstance(part, ast.Constant):
				text += str(part.value)
			elif isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None:
				text += mark(ast.unparse(part.value))
			else:
				return None
		return text, exprs
	if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
		if not (isinstance(arg.func.value, ast.Constant) and isinstance(arg.func.value.value, str)):
			return None
		positional = [ast.unparse(a) for a in arg.args]
		named = {k.arg: ast.unparse(k.value) for k in arg.keywords if k.arg}
		counter = iter(range(len(positional)))

		def field(m):
			key = m.group(1)
			if key == "":
				i = next(counter, None)
				return mark(positional[i]) if i is not None else m.group(0)
			if key.isdigit() and int(key) < len(positional):
				return mark(positional[int(key)])
			return mark(named[key]) if key in named else m.group(0)

		text = re.sub(r"\{(\w*)\}", field, arg.func.value.value)
		return (text, exprs) if "{" not in text else None
	if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
		values = (
			call.args[1]
			if len(call.args) > 1
			else next((k.value for k in call.keywords if k.arg == "values"), None)
		)
		text = arg.value
		if isinstance(values, ast.Dict):
			named = {
				k.value: ast.unparse(v)
				for k, v in zip(values.keys, values.values, strict=True)
				if isinstance(k, ast.Constant)
			}
			text = re.sub(
				r"%\((\w+)\)s", lambda m: mark(named[m.group(1)]) if m.group(1) in named else m.group(0), text
			)
		elif values is not None:
			items = values.elts if isinstance(values, (ast.Tuple, ast.List)) else [values]
			positional = iter(ast.unparse(v) for v in items)
			text = re.sub(r"%s", lambda m: mark(next(positional, "None")), text)
		if "%s" in text or "%(" in text:
			return None
		return text, exprs
	return None


def _value(raw: str, exprs: list[str]) -> str | None:
	raw = raw.strip()
	unquoted = raw[1:-1] if len(raw) > 1 and raw[0] == raw[-1] and raw[0] in "'\"" else raw
	marker = MARK_RE.fullmatch(unquoted)
	if marker:
		return exprs[int(marker.group(1))]
	if unquoted != raw and not MARK_RE.search(unquoted):
		return f'"{unquoted}"' if '"' not in unquoted and "\\" not in unquoted else repr(unquoted)
	if re.fullmatch(r"-?\d+(\.\d+)?", raw):
		return raw
	return None


def _filters(where: str | None, exprs: list[str]) -> tuple[list[str], list[str]] | None:
	"""A WHERE clause of ANDed simple conditions as filter entries ('"col": value'), or None."""
	filters, names = [], []
	if not where:
		return filters, names
	# ifnull(col, '') != '' is Frappe's "is set"; = '' is "not set".
	where = re.sub(r"""ifnull\(\s*`?(\w+)`?\s*,\s*''\s*\)\s*(!=|<>)\s*''""", r"\1 is_set", where, flags=re.I)
	where = re.sub(r"""ifnull\(\s*`?(\w+)`?\s*,\s*''\s*\)\s*=\s*''""", r"\1 not_set", where, flags=re.I)
	if re.search(r"\bor\b|\(", where, re.I):
		return None
	for cond in re.split(r"\s+and\s+", where, flags=re.I):
		state = re.fullmatch(r"(\w+) (is_set|not_set)", cond.strip())
		if state:
			filters.append(
				f'"{state.group(1)}": ["is", "{"set" if state.group(2) == "is_set" else "not set"}"]'
			)
			continue
		c = CONDITION.match(cond.strip())
		if not c:
			return None
		column, op, raw = c.group(1), " ".join(c.group(2).lower().split()), c.group(3)
		value = _value(raw, exprs)
		if value is None:
			return None
		op = "!=" if op == "<>" else op
		filters.append(f'"{column}": {value}' if op == "=" else f'"{column}": ["{op}", {value}]')
		if value.isidentifier():
			names.append(value)
	return filters, names


# Tables with the tab prefix that are not DocTypes, so the ORM cannot reach them by name.
NOT_DOCTYPES = {"Series", "Singles", "SingleValues", "DefaultValue", "Sessions", "__Auth", "__global_search"}


def _doctype(table: str) -> str | None:
	table = table.strip("`")
	name = table[3:] if table.startswith("tab") else None
	return name if name and name not in NOT_DOCTYPES else None


def _orm_write(text: str, exprs: list[str]) -> tuple[str, list[str], list[str]] | None:
	"""frappe.db.set_value for a simple UPDATE, frappe.db.delete for a simple DELETE, or None."""
	text = " ".join(text.split()).rstrip(";")
	m = UPDATE.match(text)
	if m:
		doctype = _doctype(m.group("table"))
		parsed = _filters(m.group("where"), exprs)
		if not doctype or parsed is None or not parsed[0]:
			return None
		filters, names = parsed
		values = []
		for part in m.group("set").split(","):
			a = re.match(r"^\s*`?(\w+)`?\s*=\s*(.+?)\s*$", part)
			value = _value(a.group(2), exprs) if a else None
			if value is None:
				return None
			values.append((a.group(1), value))
			if value.isidentifier():
				names.append(value)
		# One document by name reads best as set_value(doctype, name, ...); otherwise pass filters.
		target = (
			filters[0].split(": ", 1)[1]
			if len(filters) == 1 and filters[0].startswith('"name": ')
			else "{" + ", ".join(filters) + "}"
		)
		if len(values) == 1:
			args = [f'"{doctype}"', target, f'"{values[0][0]}"', values[0][1]]
		else:
			args = [f'"{doctype}"', target, "{" + ", ".join(f'"{k}": {v}' for k, v in values) + "}"]
		args.append("update_modified=False")  # the raw UPDATE did not touch modified either
		return "frappe.db.set_value", args, names
	m = DELETE.match(text)
	if m:
		doctype = _doctype(m.group("table"))
		parsed = _filters(m.group("where"), exprs)
		if not doctype or parsed is None or not parsed[0]:
			return None  # a DELETE with no WHERE is not something to rewrite by suggestion
		filters, names = parsed
		return "frappe.db.delete", [f'"{doctype}"', "{" + ", ".join(filters) + "}"], names
	return None


def _orm_call(
	text: str, exprs: list[str], reach: str, as_dict: bool, flat: bool = False
) -> tuple[str, list[str]] | None:
	"""frappe.get_list / get_all for a simple single-table SELECT, or None. flat: sql_list, one value per row."""
	m = SELECT.match(" ".join(text.split()))
	if not m:
		return None
	doctype = _doctype(m.group("table"))
	if not doctype or " join " in text.lower():
		return None

	fields, distinct = [], False
	field_text = m.group("fields")
	if re.match(r"distinct\s+", field_text, re.I):
		distinct, field_text = True, re.sub(r"^distinct\s+", "", field_text, flags=re.I)
	for raw in field_text.split(","):
		raw = raw.strip()
		if raw == "*":
			fields.append("*")
			continue
		f = FIELD.match(raw)
		if not f:
			return None
		fields.append(f"{f.group(1)} as {f.group(2)}" if f.group(2) else f.group(1))

	parsed = _filters(m.group("where"), exprs)
	if parsed is None:
		return None
	filters, names = parsed

	# Signed-in callers get get_list, which applies their permissions. Visitors have no read
	# permission at all, and internal code is not called by users, so those keep get_all.
	fn = "frappe.get_list" if reach in ("signed-in", "readers") else "frappe.get_all"
	args = [f'"{doctype}"']
	if filters:
		args.append("filters={" + ", ".join(filters) + "}")
	if flat:
		if len(fields) != 1 or fields[0] == "*" or " as " in fields[0]:
			return None
		args.append(f'pluck="{fields[0]}"')
	else:
		args.append("fields=[" + ", ".join(f'"{f}"' for f in fields) + "]")
	if distinct:
		args.append("distinct=True")
	if m.group("order"):
		args.append(f'order_by="{" ".join(m.group("order").replace("`", "").split())}"')
	if m.group("limit"):
		args.append(f"limit={m.group('limit')}")
	if not as_dict and not flat:
		args.append("as_list=True")  # frappe.db.sql returned tuples; keep the same shape
	return fn, args, names


def _sql(tree, lines: list[str], line: int, reach: str) -> list[dict]:
	call = _call_at(tree, line, {"sql", "sql_list", "multisql"})
	if call is None:
		return []
	parsed = _template(call)
	if parsed is None:
		return []
	text, exprs = parsed
	as_dict = any(k.arg == "as_dict" and ast.unparse(k.value) not in ("0", "False") for k in call.keywords)
	indent = _indent(lines[call.lineno - 1])
	replace, insert = {}, {}

	kind = getattr(call.func, "attr", "")
	if kind == "sql":
		orm = _orm_call(text, exprs, reach, as_dict) or _orm_write(text, exprs)
	elif kind == "sql_list":
		orm = _orm_call(text, exprs, reach, False, flat=True)
	else:
		orm = None
	if orm:
		fn, args, names = orm
		one_line = f"{fn}({', '.join(args)})"
		width = len(lines[call.lineno - 1][: call.col_offset]) + len(one_line)
		new = (
			one_line
			if width <= 110
			else f"{fn}(\n" + "".join(f"{indent}\t{a},\n" for a in args) + f"{indent})"
		)
		replace.update(_replace_node(lines, call, new))
		if fn == "frappe.get_all" and reach == "internet":
			insert[call.lineno] = [
				f"{indent}# Visitors have no read permission: return only fields anyone may see."
			]
	else:
		# Not a simple query: keep the SQL, but pass every value as a parameter.
		# Already parameterised: nothing mechanical to change; the advice covers frappe.qb.
		if isinstance(call.args[0], ast.Constant):
			return []
		# Only plain variables are certainly values; anything else may be a piece of SQL.
		if not exprs or not all(re.fullmatch(r"[A-Za-z_][\w.]*", e) for e in exprs):
			return []
		keys, values = [], {}
		for expr in exprs:
			key = expr if expr.isidentifier() else expr.rsplit(".", 1)[-1]
			keys.append(key)
			values[key] = expr
		sql = MARK_RE.sub(lambda m: f"%({keys[int(m.group(1))]})s", text)
		sql = re.sub(r"""(['"])(%\(\w+\)s)\1""", r"\2", sql)
		quote = '"""' if "\n" in sql else '"'
		if quote == '"' and '"' in sql:
			quote = "'" if "'" not in sql else '"""'
		params = "{" + ", ".join(f'"{k}": {v}' for k, v in values.items()) + "}"
		rest = [ast.unparse(k) for k in call.keywords if k.arg != "values"]
		new = f"{ast.unparse(call.func)}({quote}{sql}{quote}, {', '.join([params, *rest])})"
		replace.update(_replace_node(lines, call, new))
		insert[call.lineno] = [
			f"{indent}# Frappe recommends frappe.get_list, or frappe.qb for joins and totals, over raw SQL."
		]
		names = [v for v in values.values() if v.isidentifier()]

	fn_node = _enclosing(tree, line)
	if fn_node is not None and fn_node.lineno not in replace:
		hinted = _type_hints(lines[fn_node.lineno - 1], fn_node, set(names))
		if hinted:
			replace[fn_node.lineno] = [hinted]
	return _diff(lines, replace, insert)


def _type_hints(def_line: str, fn, names: set[str] | None) -> str | None:
	"""The def line with hints on the arguments that have none: only those in names, or all of
	them when names is None. The type comes from the default (int, float, bool), else str.
	Frappe checks hints on whitelisted methods, so a caller cannot send a list or dict instead."""
	if not any(
		isinstance(d, (ast.Call, ast.Attribute, ast.Name)) and "whitelist" in ast.unparse(d)
		for d in fn.decorator_list
	):
		return None
	args = fn.args.args + fn.args.kwonlyargs
	defaults = dict(
		zip(
			[a.arg for a in fn.args.args][len(fn.args.args) - len(fn.args.defaults) :],
			fn.args.defaults,
			strict=True,
		)
	)
	defaults.update(
		{a.arg: d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True) if d is not None}
	)
	bare = [
		a.arg for a in args if a.annotation is None and a.arg != "self" and (names is None or a.arg in names)
	]
	if not bare or not def_line.rstrip().endswith(":"):
		return None
	for name in bare:
		default = defaults.get(name)
		value = default.value if isinstance(default, ast.Constant) else ""
		hint = {bool: "bool", int: "int", float: "float"}.get(type(value), "str")
		if isinstance(default, ast.Constant) and default.value is None:
			hint = "str | None"
		# With a hint, PEP 8 puts spaces around the default's "=".
		def_line = re.sub(rf"(?<=[(,\s]){name}\s*=\s*", f"{name}: {hint} = ", def_line, count=1)
		def_line = re.sub(rf"(?<=[(,\s]){name}(?=\s*[,)])", f"{name}: {hint}", def_line, count=1)
	return def_line


# ------------------------------------------------------------------ Permissions


def _permission(tree, lines: list[str], line: int) -> list[dict]:
	fn = _enclosing(tree, line)
	if fn is None or not fn.body:
		return []
	replace, insert = {}, {}
	body_indent = _indent(lines[fn.body[0].lineno - 1])
	is_doc_method = bool(fn.args.args) and fn.args.args[0].arg == "self"

	check = None
	if is_doc_method:
		check = 'self.check_permission("write")'
	else:
		params = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
		for node in ast.walk(fn):
			if not isinstance(node, ast.Call):
				continue
			name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
			if name in WRITE_CALLS and len(node.args) >= 2:
				doctype, docname = node.args[0], node.args[1]
				if (
					isinstance(doctype, ast.Constant)
					and isinstance(docname, ast.Name)
					and docname.id in params
				):
					check = f'frappe.has_permission("{doctype.value}", "{WRITE_CALLS[name]}", {docname.id}, throw=True)'
					break
	first = fn.body[0]
	if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant):
		first = fn.body[1] if len(fn.body) > 1 else None
	if first is None:
		return []
	insert[first.lineno] = [
		body_indent + (check or 'frappe.only_for("System Manager")  # the role that may do this')
	]

	# With the caller checked, reads go through get_list and writes keep normal permissions.
	for n in range(fn.lineno, fn.end_lineno + 1):
		text = lines[n - 1]
		if "ignore_permissions" not in text:
			continue
		new = re.sub(r",\s*ignore_permissions\s*=\s*(True|1)", "", text)
		new = re.sub(r"ignore_permissions\s*=\s*(True|1)\s*,?\s*", "", new)
		new = new.replace("frappe.get_all(", "frappe.get_list(")
		if new != text and not new.strip().startswith(("ignore_permissions", ")")):
			replace[n] = [new]
	return _diff(lines, replace, insert)
