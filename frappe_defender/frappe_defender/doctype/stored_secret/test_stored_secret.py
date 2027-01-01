# Copyright (c) 2026, Yasir Shaikh and Contributors
# See license.txt

import frappe
from frappe.tests import IntegrationTestCase
from frappe.utils.password import set_encrypted_password

from frappe_defender.secret_inventory import refresh

EXTRA_TEST_RECORD_DEPENDENCIES = []
IGNORE_TEST_RECORD_DEPENDENCIES = []


class IntegrationTestStoredSecret(IntegrationTestCase):
	def test_rotation_is_noticed_and_value_never_stored(self):
		settings = "Defender Settings"
		set_encrypted_password(settings, settings, "sk-first-value", "telegram_bot_token")
		refresh()
		row = frappe.get_doc("Stored Secret", {"fieldname": "telegram_bot_token", "reference_name": settings})
		self.assertFalse(row.last_changed)
		self.assertNotIn("sk-first-value", frappe.as_json(row.as_dict()))

		set_encrypted_password(settings, settings, "sk-rotated-value", "telegram_bot_token")
		refresh()
		row.reload()
		self.assertTrue(row.last_changed)

	def test_salt_is_not_listed(self):
		refresh()
		self.assertFalse(frappe.db.exists("Stored Secret", {"fieldname": "fingerprint_salt"}))
