"""Each detector, end to end: the change goes in, the right Security Alert comes out.

Every test runs in a transaction that is rolled back, and clears the Redis counters it uses.
"""

import copy
from unittest.mock import patch

import frappe
from frappe.tests import IntegrationTestCase

from frappe_defender import attack
from frappe_defender.alerts import raise_alert
from frappe_defender.api.live import pending_popups
from frappe_defender.detectors import access, burst, config, data, integrations, scripts

CACHE_KEYS = ("frappe_defender:burst:*", "frappe_defender:spraying_alerted", "frappe_defender:export_alerted:*")


def clear_counters():
	for pattern in CACHE_KEYS:
		frappe.cache.delete_keys(pattern)
		frappe.cache.delete_value(pattern)


def alerts(alert_type=None):
	filters = {"alert_type": alert_type} if alert_type else {}
	return frappe.get_all(
		"Security Alert",
		filters=filters,
		fields=["alert_type", "severity", "subject", "details"],
		order_by="creation asc",
	)


def edited(doc, **changes):
	"""The doc with changes applied, as it looks inside on_update."""
	before = copy.deepcopy(doc)
	doc.update(changes)
	doc._doc_before_save = before
	return doc


def new(doctype, **values):
	doc = frappe.get_doc({"doctype": doctype, **values})
	doc.flags.in_insert = True
	return doc


class DetectorTestCase(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self.addCleanup(frappe.db.rollback)
		self.addCleanup(clear_counters)
		clear_counters()
		frappe.db.delete("Security Alert")
		toggles = patch("frappe_defender.detectors.setting_on", return_value=True)
		toggles.start()
		self.addCleanup(toggles.stop)
		frappe.set_user("Administrator")


class TestDetectorBasics(DetectorTestCase):
	def test_toggle_off_stays_quiet(self):
		with patch("frappe_defender.detectors.setting_on", return_value=False):
			scripts.client_script_on_update(new("Client Script", dt="User", enabled=1, script="x"))
		self.assertEqual(alerts(), [])

	def test_quiet_during_migrate(self):
		with patch.dict(frappe.flags, {"in_migrate": True}):
			scripts.client_script_on_update(new("Client Script", dt="User", enabled=1, script="x"))
		self.assertEqual(alerts(), [])

	def test_burst_fires_once_at_threshold(self):
		self.assertEqual([burst("test", 1, 3) for _ in range(5)], [0, 0, 3, 0, 0])


class TestSettingsWeakened(DetectorTestCase):
	def system_settings(self, **before):
		doc = frappe.get_doc("System Settings")
		doc.update(before)
		return doc

	def test_2fa_off_is_critical(self):
		doc = edited(self.system_settings(enable_two_factor_auth=1), enable_two_factor_auth=0)
		config.system_settings_on_update(doc)
		[alert] = alerts("Settings Weakened")
		self.assertEqual(alert.severity, "Critical")
		self.assertIn("2FA turned off", alert.details)

	def test_longer_sessions_and_more_attempts_are_high(self):
		doc = edited(
			self.system_settings(session_expiry="06:00", allow_consecutive_login_attempts=3),
			session_expiry="240:00",
			allow_consecutive_login_attempts=50,
		)
		config.system_settings_on_update(doc)
		[alert] = alerts("Settings Weakened")
		self.assertEqual(alert.severity, "High")
		self.assertIn("Sessions made longer", alert.details)
		self.assertIn("More failed logins allowed", alert.details)

	def test_stronger_settings_stay_quiet(self):
		doc = edited(
			self.system_settings(enable_two_factor_auth=0, minimum_password_score=2),
			enable_two_factor_auth=1,
			minimum_password_score=4,
		)
		config.system_settings_on_update(doc)
		self.assertEqual(alerts(), [])

	def test_public_signup(self):
		doc = frappe.get_doc("Website Settings")
		doc.disable_signup = 1
		config.website_settings_on_update(edited(doc, disable_signup=0))
		self.assertEqual(len(alerts("Settings Weakened")), 1)


class TestIntegrations(DetectorTestCase):
	def test_webhook_alert_shows_host_not_token(self):
		doc = new(
			"Webhook",
			enabled=1,
			webhook_doctype="Customer",
			webhook_docevent="on_update",
			request_url="https://collector.example.net/hook?token=s3cret-value",
		)
		integrations.webhook_on_update(doc)
		[alert] = alerts("Integration Change")
		self.assertIn("collector.example.net", alert.subject)
		self.assertNotIn("s3cret-value", alert.subject + alert.details)

	def test_disabled_webhook_stays_quiet(self):
		integrations.webhook_on_update(new("Webhook", enabled=0, request_url="https://x.example"))
		self.assertEqual(alerts(), [])

	def test_oauth_client(self):
		doc = new("OAuth Client", app_name="Helper", skip_authorization=1, redirect_uris="https://x.example")
		integrations.oauth_client_on_update(doc)
		[alert] = alerts("Integration Change")
		self.assertIn("skips the consent screen", alert.details)

	def test_ldap_points_at_host(self):
		doc = new("LDAP Settings", enabled=1, ldap_server_url="ldap://ldap.example.org:389")
		integrations.ldap_settings_on_update(doc)
		self.assertIn("ldap.example.org", alerts("Integration Change")[0].subject)


class TestBrowserScripts(DetectorTestCase):
	def test_new_client_script(self):
		scripts.client_script_on_update(new("Client Script", dt="User", enabled=1, script="a\nb"))
		[alert] = alerts("Client Script")
		self.assertIn("Client Script on User added", alert.subject)

	def test_disabled_client_script_stays_quiet(self):
		scripts.client_script_on_update(new("Client Script", dt="User", enabled=0, script="x"))
		self.assertEqual(alerts(), [])

	def test_website_javascript(self):
		doc = frappe.get_doc("Website Script")
		doc.javascript = ""
		scripts.website_script_on_update(edited(doc, javascript="fetch('https://x.example')"))
		self.assertEqual(len(alerts("Client Script")), 1)


class TestAccess(DetectorTestCase):
	def perm(self, role, **perms):
		return frappe.get_doc({"doctype": "Custom DocPerm", "parent": "ToDo", "role": role, **perms})

	def test_guest_read_is_critical(self):
		access.custom_docperm_on_update(self.perm("Guest", read=1))
		self.assertEqual(alerts("Permission Change")[0].severity, "Critical")

	def test_all_read_is_high_and_all_write_is_critical(self):
		access.custom_docperm_on_update(self.perm("All", read=1))
		access.custom_docperm_on_update(self.perm("All", read=1, write=1))
		self.assertEqual([a.severity for a in alerts("Permission Change")], ["High", "Critical"])

	def test_normal_role_stays_quiet(self):
		access.custom_docperm_on_update(self.perm("System Manager", read=1, write=1))
		self.assertEqual(alerts(), [])

	def test_impersonation(self):
		log = frappe.get_doc(
			{"doctype": "Activity Log", "operation": "Impersonate", "user": "Administrator", "subject": "x"}
		)
		access.activity_log_after_insert(log)
		self.assertEqual(len(alerts("Impersonation")), 1)

	def test_password_spraying_across_accounts_and_ips(self):
		self.addCleanup(setattr, frappe.local, "request_ip", getattr(frappe.local, "request_ip", None))
		for i in range(access.SPRAY_USERS):
			frappe.local.request_ip = f"203.0.113.{i}"  # Activity Log takes the IP from the request
			frappe.get_doc(
				{
					"doctype": "Activity Log",
					"operation": "Login",
					"status": "Failed",
					"user": f"victim{i}@example.com",
					"subject": "Login failed",
				}
			).insert(ignore_permissions=True, ignore_links=True)
		[alert] = alerts("Password Spraying")
		self.assertIn(f"{access.SPRAY_USERS} accounts from {access.SPRAY_USERS} IPs", alert.subject)


class TestData(DetectorTestCase):
	def test_mass_deletion(self):
		with patch.object(data, "DELETE_THRESHOLD", 3):
			for i in range(4):
				data.any_on_trash(frappe._dict(doctype="ToDo", name=f"T{i}"))
		[alert] = alerts("Mass Deletion")
		self.assertEqual(alert.severity, "Critical")

	def test_log_deletions_do_not_count(self):
		with patch.object(data, "DELETE_THRESHOLD", 2):
			for i in range(3):
				data.any_on_trash(frappe._dict(doctype="Error Log", name=f"E{i}"))
		self.assertEqual(alerts(), [])

	def test_public_html_file_is_risky(self):
		data.file_after_insert(
			frappe.get_doc({"doctype": "File", "file_name": "login.html", "is_private": 0})
		)
		self.assertEqual(alerts("Risky File")[0].severity, "Medium")

	def test_private_or_safe_files_stay_quiet(self):
		data.file_after_insert(
			frappe.get_doc({"doctype": "File", "file_name": "login.html", "is_private": 1})
		)
		data.file_after_insert(
			frappe.get_doc({"doctype": "File", "file_name": "invoice.pdf", "is_private": 0})
		)
		self.assertEqual(alerts(), [])

	def test_automation_burst_only_for_web_requests(self):
		version = frappe._dict(doctype="Version")
		with patch.object(data, "SPEED_THRESHOLD", 3):
			for _ in range(3):
				data.version_after_insert(version)  # no request: background job
			self.assertEqual(alerts(), [])
			# A stand-in web request: the live pop-up builds links from its host.
			request = frappe._dict(host="localhost", headers={})
			with patch.object(frappe.local, "request", request, create=True):
				for _ in range(3):
					data.version_after_insert(version)
		self.assertEqual(len(alerts("Automation Burst")), 1)

	def test_export_burst(self):
		for _ in range(2):
			frappe.get_doc(
				{
					"doctype": "Access Log",
					"user": "Administrator",
					"export_from": "Customer",
					"file_type": "CSV",
				}
			).insert(ignore_permissions=True)
		with patch.object(data, "EXPORT_THRESHOLD", 2), patch.object(frappe.db, "commit"):
			data.scan_exports()
			data.scan_exports()  # alerts once per window
		self.assertEqual(len(alerts("Data Export")), 1)


class TestAttackPattern(DetectorTestCase):
	def test_two_kinds_raise_one_critical_attack_alert(self):
		raise_alert("New User", "Medium", "New desk user")
		self.assertEqual(alerts("Possible Attack"), [])
		raise_alert("Privileged Role", "High", "Given System Manager")
		raise_alert("Integration Change", "High", "Webhook added")
		[attack_alert] = alerts("Possible Attack")
		self.assertEqual(attack_alert.severity, "Critical")
		self.assertIn("3 risky changes", attack_alert.subject)
		for kind in ("New User", "Privileged Role", "Integration Change"):
			self.assertIn(kind, attack_alert.details)
		self.assertIn("Do this now:", attack_alert.details)

	def test_same_kind_repeated_is_not_an_attack(self):
		raise_alert("Failed Logins", "Medium", "a")
		raise_alert("Failed Logins", "Medium", "b")
		self.assertEqual(alerts("Possible Attack"), [])

	def test_scan_alerts_do_not_count(self):
		self.assertIsNone(attack.check("Scan"))

	def test_attack_alert_comes_first_in_popups(self):
		raise_alert("New User", "High", "New desk user")
		raise_alert("API Key", "Critical", "API key generated")
		popups = pending_popups()
		self.assertEqual(popups[0]["alert_type"], "Possible Attack")
		self.assertEqual({p["alert_type"] for p in popups}, {"Possible Attack", "New User", "API Key"})
