# Copyright (c) 2026, Yasir Shaikh and Contributors
# See license.txt

import frappe
from frappe.tests import IntegrationTestCase

from frappe_defender.checks import CHECKS
from frappe_defender.tasks import run_scan

EXTRA_TEST_RECORD_DEPENDENCIES = []
IGNORE_TEST_RECORD_DEPENDENCIES = []


class IntegrationTestSecurityScan(IntegrationTestCase):
	def test_scan_runs_every_check(self):
		scan = frappe.get_doc("Security Scan", run_scan())
		self.assertEqual(len(scan.items), len(CHECKS))
		self.assertTrue(0 <= scan.score <= 100)
		self.assertEqual(scan.passed + scan.warnings + scan.failed, len(CHECKS))

	def test_two_factor_check_follows_settings(self):
		with self.change_settings("System Settings", {"enable_two_factor_auth": 0}):
			scan = frappe.get_doc("Security Scan", run_scan())
			row = next(i for i in scan.items if i.check == "Two-factor authentication")
			self.assertEqual(row.status, "Fail")
			self.assertEqual(scan.rating, "At Risk")
