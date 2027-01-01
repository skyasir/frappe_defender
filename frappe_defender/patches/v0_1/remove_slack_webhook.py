import frappe


def execute():
	"""Raven replaced Slack. Delete the saved Slack webhook URL so the secret does not linger."""
	frappe.db.delete("__Auth", {"doctype": "Defender Settings", "fieldname": "slack_webhook_url"})
