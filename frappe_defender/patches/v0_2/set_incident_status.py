import frappe


def execute():
	"""Alerts someone already checked count as resolved incidents."""
	frappe.db.set_value("Security Alert", {"acknowledged": 1}, "incident_status", "Resolved", update_modified=False)
