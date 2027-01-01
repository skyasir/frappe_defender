import frappe
from frappe import _

ENTRIES = (
	(
		"defender frappe security score scan audit",
		"Frappe Defender: Security Scans",
		"Your site's security score",
		["List", "Security Scan"],
	),
	(
		"defender frappe security alert alerts intrusion",
		"Frappe Defender: Security Alerts",
		"New users, admin roles, API keys",
		["List", "Security Alert"],
	),
	(
		"defender frappe secret secrets key keys rotate rotation",
		"Frappe Defender: Stored Secrets",
		"Where secrets live and when they changed",
		["List", "Stored Secret"],
	),
	(
		"defender frappe settings webhook raven telegram",
		"Defender Settings",
		"Alert channels and rules",
		["Form", "Defender Settings"],
	),
)


def awesomebar_results(txt: str) -> list[dict]:
	"""v16 awesomebar_search hook: offer Frappe Defender pages to System Managers."""
	if "System Manager" not in frappe.get_roles():
		return []
	words = txt.lower().split()
	return [
		{"label": _(label), "description": _(description), "route": route, "index": 90}
		for keywords, label, description, route in ENTRIES
		if any(word in keywords for word in words)
	]
