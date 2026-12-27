import frappe

SETTINGS = "Watchtower Settings"


def execute():
	"""Turn on desk pop-ups and set the attack window on sites installed before they existed."""
	saved = {
		row[0]
		for row in frappe.db.sql(
			"select field from `tabSingles` where doctype = %s and field in ('show_desk_popups', 'attack_window_minutes')",
			SETTINGS,
		)
	}
	if "show_desk_popups" not in saved:
		frappe.db.set_single_value(SETTINGS, "show_desk_popups", 1)
	if "attack_window_minutes" not in saved:
		frappe.db.set_single_value(SETTINGS, "attack_window_minutes", 60)
