import frappe
from frappe import _

ENTRIES = (
	(
		"watchtower security score scan audit",
		"Watchtower: Security Scans",
		"Your site's security score",
		["List", "Security Scan"],
	),
	(
		"watchtower security alert alerts intrusion",
		"Watchtower: Security Alerts",
		"New users, admin roles, API keys",
		["List", "Security Alert"],
	),
	(
		"watchtower secret secrets key keys rotate rotation",
		"Watchtower: Stored Secrets",
		"Where secrets live and when they changed",
		["List", "Stored Secret"],
	),
	(
		"watchtower settings webhook raven telegram",
		"Watchtower Settings",
		"Alert channels and rules",
		["Form", "Watchtower Settings"],
	),
)


def awesomebar_results(txt: str) -> list[dict]:
	"""v16 awesomebar_search hook: offer Watchtower pages to System Managers."""
	if "System Manager" not in frappe.get_roles():
		return []
	words = txt.lower().split()
	return [
		{"label": _(label), "description": _(description), "route": route, "index": 90}
		for keywords, label, description, route in ENTRIES
		if any(word in keywords for word in words)
	]
