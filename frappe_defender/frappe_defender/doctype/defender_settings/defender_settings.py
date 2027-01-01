# Copyright (c) 2026, Yasir Shaikh and contributors
# For license information, please see license.txt

import frappe
from frappe import _
from frappe.model.document import Document

from frappe_defender.utils import split_lines


class DefenderSettings(Document):
	# begin: auto-generated types
	# This code is auto-generated. Do not modify anything in this block.

	from typing import TYPE_CHECKING

	if TYPE_CHECKING:
		from frappe.types import DF

		alert_email_recipients: DF.SmallText | None
		alert_on_api_key: DF.Check
		alert_on_automation_burst: DF.Check
		alert_on_client_script: DF.Check
		alert_on_data_exfiltration: DF.Check
		alert_on_failed_logins: DF.Check
		alert_on_impersonation: DF.Check
		alert_on_injection: DF.Check
		alert_on_integrations: DF.Check
		alert_on_new_ip_login: DF.Check
		alert_on_new_user: DF.Check
		alert_on_password_spraying: DF.Check
		alert_on_permissions: DF.Check
		alert_on_privileged_role: DF.Check
		alert_on_risky_files: DF.Check
		alert_on_server_script: DF.Check
		alert_on_settings_change: DF.Check
		attack_window_minutes: DF.Int
		failed_login_threshold: DF.Int
		failed_login_window: DF.Int
		fingerprint_salt: DF.Password | None
		privileged_roles: DF.SmallText | None
		raven_bot: DF.Data | None
		raven_channel: DF.Data | None
		rotate_if_unchanged_since: DF.Date | None
		rotation_days: DF.Int
		show_desk_popups: DF.Check
		telegram_bot_token: DF.Password | None
		telegram_chat_id: DF.Data | None
	# end: auto-generated types

	def validate(self):
		if self.failed_login_threshold is not None and self.failed_login_threshold < 3:
			self.failed_login_threshold = 3
		if not self.privileged_roles:
			self.privileged_roles = "System Manager"
		self.validate_raven()

	def on_update(self):
		self.alert_if_weakened()

	def alert_if_weakened(self):
		"""Switching Frappe Defender's own alerts off is what an attacker would do first, so say so.

		The alert also goes to the channels as they were before the change."""
		from frappe_defender.utils import is_setup_run

		before = self.get_doc_before_save()
		if not before or is_setup_run():
			return

		changes = []
		for df in self.meta.fields:
			f = df.fieldname
			if (f.startswith("alert_on_") or f == "show_desk_popups") and before.get(f) and not self.get(f):
				changes.append(_("{0} was switched off").format(_(df.label)))

		old_emails = set(split_lines(before.alert_email_recipients))
		removed = old_emails - set(split_lines(self.alert_email_recipients))
		if removed:
			changes.append(_("Alert emails no longer go to {0}").format(", ".join(sorted(removed))))
		if (before.raven_bot, before.raven_channel) != (self.raven_bot, self.raven_channel) and before.raven_channel:
			changes.append(_("Raven alerts were moved or switched off"))
		if before.telegram_chat_id and before.telegram_chat_id != self.telegram_chat_id:
			changes.append(_("Telegram alerts were moved or switched off"))
		if not changes:
			return

		from frappe_defender.alerts import raise_alert
		from frappe_defender.detectors import actor, ip

		raise_alert(
			"Settings Weakened",
			"Critical",
			_("Frappe Defender monitoring changed by {0}").format(actor()),
			details="\n".join(changes)
			+ "\n\n"
			+ _("If you did not make this change, turn these back on and check who has System Manager."),
			user=frappe.session.user,
			ip_address=ip(),
			reference_doctype=self.doctype,
			reference_name=self.name,
			also_notify={
				"emails": sorted(old_emails),
				"raven_bot": before.raven_bot,
				"raven_channel": before.raven_channel,
				"telegram_chat_id": before.telegram_chat_id,
			},
		)

	def validate_raven(self):
		self.raven_bot = (self.raven_bot or "").strip()
		self.raven_channel = (self.raven_channel or "").strip()
		if not self.raven_bot and not self.raven_channel:
			return
		if "raven" not in frappe.get_installed_apps():
			frappe.throw(_("Install the Raven app on this site to send alerts to Raven."))
		if not (self.raven_bot and self.raven_channel):
			frappe.throw(_("Set both the Raven bot and the Raven channel, or leave both empty."))
		if not frappe.db.exists("Raven Bot", self.raven_bot):
			frappe.throw(_("Raven bot {0} was not found.").format(frappe.bold(self.raven_bot)))
		# Accept a channel's name as well as its ID, and keep the ID.
		channel = frappe.db.exists("Raven Channel", self.raven_channel) or frappe.db.get_value(
			"Raven Channel", {"channel_name": self.raven_channel, "is_direct_message": 0}, "name"
		)
		if not channel:
			frappe.throw(_("Raven channel {0} was not found.").format(frappe.bold(self.raven_channel)))
		self.raven_channel = channel
