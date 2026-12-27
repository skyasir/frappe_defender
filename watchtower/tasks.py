import frappe

from watchtower import checks
from watchtower.alerts import raise_alert


def run_scan() -> str:
	"""Refresh the secret list, run every check, save a Security Scan and return its name."""
	from watchtower.secret_inventory import refresh

	refresh()
	results = checks.run_all()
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
	frappe.only_for("System Manager")
	return run_scan()
