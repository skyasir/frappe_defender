import frappe

from frappe_defender import checks
from frappe_defender.alerts import raise_alert


def run_scan(on_step=None) -> str:
	"""Refresh the secret list, run every check, save a Security Scan and return its name.

	``on_step`` is told about each step as it finishes, for the live scan view.
	"""
	from frappe_defender import code_scan
	from frappe_defender.secret_inventory import refresh

	step = on_step or (lambda **kw: None)
	step(kind="start", total=len(checks.CHECKS) + 2)
	refresh()
	secrets = frappe.get_all("Stored Secret", fields=["status"])
	due = sum(s.status == "Rotate Now" for s in secrets)
	step(
		kind="secrets",
		label="Stored keys and passwords",
		category="Secrets",
		status="Warn" if due else "Pass",
		detail=f"Fingerprinted {len(secrets)} stored secrets, {due} due for rotation. Values are never read out.",
	)
	try:
		found = code_scan.run()
		c = found["counts"]
		step(
			kind="code",
			label="Reading custom app code",
			category="App code",
			status="Fail" if c["Critical"] + c["High"] else ("Warn" if c["Medium"] else "Pass"),
			detail=f"Read the Python in {', '.join(found['apps']) or 'no custom apps'}: {found['open']} open findings.",
		)
	except Exception:
		frappe.log_error(title="Frappe Defender: code scan failed")
		step(kind="code", label="Reading custom app code", category="App code", status="Warn", detail="The code scan could not run.")
	results = checks.run_all(
		lambda r: step(kind="check", label=r.check, category=r.category, status=r.status, detail=r.detail)
	)
	value = checks.score(results)
	scan = frappe.get_doc(
		{
			"doctype": "Security Scan",
			"scanned_on": frappe.utils.now_datetime(),
			"score": value,
			"rating": checks.rating(results, value),
			"passed": sum(r.status == "Pass" for r in results),
			"warnings": sum(r.status == "Warn" for r in results),
			"failed": sum(r.status == "Fail" for r in results),
			"items": [r.as_row() for r in results],
		}
	).insert(ignore_permissions=True)
	return scan.name


def daily_scan():
	"""Daily: refresh is hourly already, so just scan, and alert when the score drops."""
	previous = frappe.get_all("Security Scan", fields=["score"], order_by="creation desc", limit=1)
	name = run_scan()
	scan = frappe.get_doc("Security Scan", name)
	if previous and scan.score < previous[0].score:
		new_fails = [row.check for row in scan.items if row.status == "Fail"]
		raise_alert(
			"Scan",
			"High" if scan.rating == "At Risk" else "Medium",
			f"Security score dropped from {previous[0].score}% to {scan.score}%",
			details="Failing: " + ", ".join(new_fails) if new_fails else "",
			reference_doctype="Security Scan",
			reference_name=scan.name,
		)


@frappe.whitelist(methods=["POST"])
def scan_now() -> str:
	"""Scan now, for Desk's Run scan buttons. Returns the Security Scan's name."""
	frappe.only_for("System Manager")
	return run_scan()


@frappe.whitelist(methods=["POST"])
def scan_live() -> dict:
	"""Scan now, sending each step to the person's browser as it finishes. The steps also come back
	in the reply, for a browser the realtime socket does not reach."""
	frappe.only_for("System Manager")
	user = frappe.session.user
	steps = []

	def on_step(**step):
		step["index"] = len(steps)
		steps.append(step)
		frappe.publish_realtime("frappe_defender_scan", step, user=user)

	name = run_scan(on_step)
	scan = frappe.db.get_value("Security Scan", name, ["score", "rating", "passed", "warnings", "failed"], as_dict=True)
	previous = frappe.get_all(
		"Security Scan", filters={"name": ["!=", name]}, fields=["score"], order_by="creation desc", limit=1
	)
	return {
		"name": name,
		**scan,
		"previous_score": previous[0].score if previous else None,
		"steps": steps,
	}
