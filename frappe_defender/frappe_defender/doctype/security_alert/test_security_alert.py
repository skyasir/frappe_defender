# Copyright (c) 2026, Yasir Shaikh and Contributors
# See license.txt

import frappe
from frappe.core.doctype.activity_log.activity_log import add_authentication_log
from frappe.core.doctype.user.user import generate_keys
from frappe.tests import IntegrationTestCase

EXTRA_TEST_RECORD_DEPENDENCIES = []
IGNORE_TEST_RECORD_DEPENDENCIES = []


def alerts(alert_type, **filters):
	return frappe.get_all("Security Alert", filters={"alert_type": alert_type, **filters}, pluck="name")


class IntegrationTestSecurityAlert(IntegrationTestCase):
	def setUp(self):
		frappe.db.delete("Security Alert")
		self.email = "frappe-defender-test@example.com"
		if frappe.db.exists("User", {"email": self.email}):
			frappe.delete_doc("User", frappe.db.get_value("User", {"email": self.email}), force=True)

	def make_user(self, roles=()):
		user = frappe.get_doc(
			{"doctype": "User", "email": self.email, "first_name": "Guard Test", "send_welcome_email": 0}
		)
		for role in roles:
			user.append("roles", {"role": role})
		return user.insert(ignore_permissions=True)

	def test_new_user_alert(self):
		user = self.make_user()
		self.assertTrue(alerts("New User", user=user.name))

	def test_privileged_role_alert(self):
		user = self.make_user()
		self.assertFalse(alerts("Privileged Role", user=user.name))
		user.add_roles("System Manager")
		self.assertTrue(alerts("Privileged Role", user=user.name))

	def test_api_key_alert(self):
		user = self.make_user()
		generate_keys(user.name)
		self.assertTrue(alerts("API Key", user=user.name))

	def test_server_script_alert(self):
		script = frappe.get_doc(
			{
				"doctype": "Server Script",
				"name": "Frappe Defender Test Script",
				"script_type": "API",
				"api_method": "frappe_defender_test",
				"script": "frappe.response['message'] = 'hi'",
				"disabled": 1,
			}
		)
		try:
			script.insert(ignore_permissions=True)
		except frappe.ValidationError:
			self.skipTest("Server Scripts are turned off on this bench")
		self.assertTrue(alerts("Server Script", reference_name=script.name))
		script.delete(ignore_permissions=True)

	def test_failed_login_burst(self):
		ip = "203.0.113.7"
		frappe.cache.delete_value(f"frappe_defender:failed_login_alerted:{ip}")
		frappe.local.request_ip = ip
		with self.change_settings(
			"Defender Settings", {"failed_login_threshold": 3, "failed_login_window": 10}
		):
			for _ in range(3):
				add_authentication_log("Incorrect password", "nobody@example.com", status="Failed")
		self.assertEqual(len(alerts("Failed Logins", ip_address=ip)), 1)
		# A second burst inside the window does not alert again.
		add_authentication_log("Incorrect password", "nobody@example.com", status="Failed")
		self.assertEqual(len(alerts("Failed Logins", ip_address=ip)), 1)
