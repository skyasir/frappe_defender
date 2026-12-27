# Copyright (c) 2026, Yasir Shaikh and contributors
# For license information, please see license.txt

from frappe.model.document import Document


class WatchtowerSettings(Document):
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
		rotate_if_unchanged_since: DF.Date | None
		rotation_days: DF.Int
		show_desk_popups: DF.Check
		slack_webhook_url: DF.Password | None
		telegram_bot_token: DF.Password | None
		telegram_chat_id: DF.Data | None
	# end: auto-generated types

	def validate(self):
		if self.failed_login_threshold is not None and self.failed_login_threshold < 3:
			self.failed_login_threshold = 3
		if not self.privileged_roles:
			self.privileged_roles = "System Manager"
