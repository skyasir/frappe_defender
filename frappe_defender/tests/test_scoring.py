from datetime import timedelta

from frappe.tests import UnitTestCase
from frappe.utils import now_datetime

from frappe_defender.checks import Result, rating, score
from frappe_defender.secret_inventory import fingerprint, status_for


def r(status, severity="High"):
	return Result("x", "Login", status, severity, "")


class UnitTestScoring(UnitTestCase):
	def test_all_pass_is_100(self):
		results = [r("Pass"), r("Pass", "Critical")]
		self.assertEqual(score(results), 100)
		self.assertEqual(rating(results, 100), "Good")

	def test_weighted_by_severity(self):
		# Critical weighs 5, Low weighs 1: failing the critical one costs most.
		self.assertEqual(score([r("Fail", "Critical"), r("Pass", "Low")]), 17)
		self.assertEqual(score([r("Pass", "Critical"), r("Fail", "Low")]), 83)

	def test_warn_is_half(self):
		self.assertEqual(score([r("Warn")]), 50)

	def test_critical_fail_is_always_at_risk(self):
		results = [r("Fail", "Critical")] + [r("Pass")] * 20
		self.assertEqual(rating(results, score(results)), "At Risk")


class UnitTestSecretStatus(UnitTestCase):
	def test_untracked_new_secret(self):
		self.assertEqual(status_for(None, now_datetime(), 90, None), "Not Tracked Yet")

	def test_unchanged_for_whole_period_is_overdue(self):
		old = now_datetime() - timedelta(days=91)
		self.assertEqual(status_for(None, old, 90, None), "Rotate Now")

	def test_rotation_window(self):
		now = now_datetime()
		self.assertEqual(status_for(now - timedelta(days=10), now, 90, None), "OK")
		self.assertEqual(status_for(now - timedelta(days=80), now, 90, None), "Rotate Soon")

	def test_breach_date_flags_older_secrets(self):
		now = now_datetime()
		breach = (now - timedelta(days=4)).date()
		self.assertEqual(status_for(now - timedelta(days=5), now, 90, breach), "Rotate Now")
		self.assertEqual(status_for(now - timedelta(days=1), now, 90, breach), "OK")
		self.assertEqual(status_for(None, now, 90, breach), "Rotate Now")

	def test_fingerprint_is_salted(self):
		self.assertNotEqual(fingerprint(b"a", "sk-123"), fingerprint(b"b", "sk-123"))
		self.assertEqual(fingerprint(b"a", "sk-123"), fingerprint(b"a", "sk-123"))
