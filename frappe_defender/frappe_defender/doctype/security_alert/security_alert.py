# Copyright (c) 2026, Yasir Shaikh and contributors
# For license information, please see license.txt

import frappe
from frappe.model.document import Document


class SecurityAlert(Document):
	# begin: auto-generated types
	# This code is auto-generated. Do not modify anything in this block.

	from typing import TYPE_CHECKING

	if TYPE_CHECKING:
		from frappe.types import DF

		acknowledged: DF.Check
		alert_type: DF.Literal[
			"New User",
			"Privileged Role",
			"API Key",
			"Server Script",
			"Failed Logins",
			"New IP Login",
			"Settings Weakened",
			"Integration Change",
			"Client Script",
			"Permission Change",
			"Impersonation",
			"Password Spraying",
			"Data Export",
			"Mass Deletion",
			"Risky File",
			"Automation Burst",
			"App Code",
			"Injection Attempt",
			"Blocked Call",
			"Possible Attack",
			"Scan",
		]
		delivery_log: DF.SmallText | None
		delivery_status: DF.Literal["Pending", "Sent", "Partly Sent", "Not Sent"]
		details: DF.SmallText | None
		ip_address: DF.Data | None
		reference_doctype: DF.Link | None
		reference_name: DF.DynamicLink | None
		reported_on: DF.Datetime | None
		severity: DF.Literal["Low", "Medium", "High", "Critical"]
		subject: DF.Data | None
		user: DF.Link | None
	# end: auto-generated types

	def on_trash(self):
		"""Desk can't delete alerts (no delete permission), so a delete means someone went around
		that, with code or the console. Old alerts cleared by the log cleanup don't come here."""
		from frappe_defender.utils import is_setup_run

		if is_setup_run() or frappe.flags.in_uninstall:
			return
		from frappe_defender.alerts import raise_alert
		from frappe_defender.detectors import actor, ip

		raise_alert(
			"Settings Weakened",
			"Critical",
			f"A Security Alert was deleted by {actor()}",
			details=(
				f"Deleted: {self.name}, {self.severity} {self.alert_type}: {self.subject}\n"
				"Someone may be hiding their tracks. The deleted alert can be restored from the "
				"Deleted Document list."
			),
			user=frappe.session.user,
			ip_address=ip(),
		)

	@staticmethod
	def clear_old_logs(days: int = 365):
		"""Used by the log cleanup through `default_log_clearing_doctypes`."""
		from frappe.query_builder import Interval
		from frappe.query_builder.functions import Now

		table = frappe.qb.DocType("Security Alert")
		frappe.db.delete(table, filters=(table.creation < (Now() - Interval(days=days))))
