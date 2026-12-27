import frappe


def has_app_permission() -> bool:
	"""Apps screen: show Watchtower only to System Managers. v16 needs an explicit True."""
	return "System Manager" in frappe.get_roles()
