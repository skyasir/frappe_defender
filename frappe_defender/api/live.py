"""Lets the desk show alerts that were raised while nobody was signed in."""

import frappe
from frappe.utils import add_to_date, now_datetime

from frappe_defender.live import payload


@frappe.whitelist(methods=["GET"])
def pending_popups() -> list[dict]:
	"""Unchecked High and Critical alerts from the last 24 hours, attack alerts first."""
	if "System Manager" not in frappe.get_roles():
		return []
	rows = frappe.get_all(
		"Security Alert",
		filters={
			"acknowledged": 0,
			"severity": ["in", ["High", "Critical"]],
			"creation": [">=", add_to_date(now_datetime(), hours=-24)],
		},
		pluck="name",
		order_by="creation desc",
		limit=20,
	)
	alerts = [frappe.get_doc("Security Alert", name) for name in rows]
	alerts.sort(key=lambda a: (a.alert_type != "Possible Attack", a.severity != "Critical"))
	result = []
	for alert in alerts[:5]:
		data = payload(alert)
		data["version"] = str(alert.modified)
		result.append(data)
	return result
