"""The request firewall: blocked methods are refused, injection attempts on custom app methods
are logged and alerted, and nothing here breaks a normal request.

Each test fakes the incoming request on frappe.local and rolls back what it wrote. The firewall
commits its own records (a refused request is rolled back), so commit is stubbed out here.
"""

from dataclasses import asdict
from types import SimpleNamespace
from unittest.mock import patch

import frappe
from frappe.tests import IntegrationTestCase

from frappe_defender import code_scan, firewall

LEAKY = """
import frappe

@frappe.whitelist(allow_guest=True)
def order_status(order_id):
	return frappe.db.sql(f"select status from `tabSales Order` where name = '{order_id}'")

@frappe.whitelist()
def calculate(expression):
	return eval(expression)

class Order:
	@frappe.whitelist()
	def close(self):
		frappe.db.set_value("ToDo", self.name, "status", "Closed", ignore_permissions=True)
"""
METHOD = "leaky_app.api.order_status"


class FirewallCase(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self.addCleanup(frappe.db.rollback)
		self.addCleanup(self.clear_cache)
		self.clear_cache()
		for doctype in ("Security Alert", "API Attempt", "Blocked Method", code_scan.FINDING):
			frappe.db.delete(doctype)
		frappe.db.set_single_value("Defender Settings", "alert_on_injection", 1)
		for target, value in (
			("frappe_defender.firewall._custom_modules", lambda: {"leaky_app"}),
			("frappe.db.commit", lambda *a, **kw: None),
		):
			p = patch(target, side_effect=value)
			p.start()
			self.addCleanup(p.stop)
		saved = {k: getattr(frappe.local, k, None) for k in ("request", "request_ip", "form_dict")}
		self.addCleanup(lambda: [setattr(frappe.local, k, v) for k, v in saved.items()])

	def clear_cache(self):
		frappe.cache.delete_keys("frappe_defender:attempt:*")
		firewall.clear_cache()

	def call(self, method=METHOD, ip="203.0.113.9", **args):
		frappe.local.request = SimpleNamespace(path=f"/api/method/{method}")
		frappe.local.request_ip = ip
		frappe.local.form_dict = frappe._dict(args)
		firewall.before_request()

	def alerts(self, alert_type):
		return frappe.get_all(
			"Security Alert",
			filters={"alert_type": alert_type},
			fields=["subject", "severity", "reference_doctype"],
		)

	def add_finding(self):
		for f in code_scan.scan_source(LEAKY, "leaky_app", "leaky_app/api.py"):
			frappe.get_doc({"doctype": code_scan.FINDING, **asdict(f), "status": "Open"}).insert(
				ignore_permissions=True
			)
		return frappe.db.get_value(code_scan.FINDING, {"method": METHOD, "rule": "sql-injection"})


class TestSignals(FirewallCase):
	def signal(self, value):
		frappe.local.form_dict = frappe._dict(q=value)
		return firewall._injection(METHOD)

	def test_attacks_are_recognised(self):
		for value, expected in (
			("SO-0001' or '1'='1", "SQL injection"),
			("x' union select name, password from `__Auth`", "SQL injection"),
			("1' and sleep(5)--", "SQL injection"),
			("__import__('os').popen('whoami').read()", "Python code"),
			("os.system('id')", "Python code"),
			("{{ config.items() }}", "Template injection"),
			("../../../../etc/passwd", "Path traversal"),
		):
			with self.subTest(value=value):
				self.assertEqual(self.signal(value), expected)

	def test_ordinary_input_is_left_alone(self):
		for value in (
			"SO-0001",
			"O'Brien and Sons",
			"2 + 2",
			"Price (incl. tax)",
			"select a colour",
			"notes/2027/jan.txt",
		):
			with self.subTest(value=value):
				self.assertIsNone(self.signal(value))

	def test_passwords_are_not_inspected_or_stored(self):
		self.call(pwd="x' or '1'='1")
		self.assertEqual(frappe.db.count("API Attempt"), 0)
		self.call(order_id="x' or '1'='1", password="hunter2hunter2")
		payload = frappe.db.get_value("API Attempt", {}, "payload")
		self.assertIn("password=•••", payload)
		self.assertNotIn("hunter2", payload)

	def test_frappe_methods_are_not_inspected(self):
		self.call("frappe.client.get_list", doctype="x' or '1'='1")
		self.assertEqual(frappe.db.count("API Attempt"), 0)

	def test_switched_off_means_no_alerts(self):
		frappe.db.set_single_value("Defender Settings", "alert_on_injection", 0)
		self.call(order_id="x' or '1'='1")
		self.assertEqual(frappe.db.count("API Attempt"), 0)


class TestInjection(FirewallCase):
	def test_attack_on_a_known_hole_is_critical(self):
		finding = self.add_finding()
		self.call(order_id="SO-0001' or '1'='1")
		[alert] = self.alerts("Injection Attempt")
		self.assertEqual(alert.severity, "Critical")
		self.assertEqual(alert.subject, "SQL injection attempt on order_status() from 203.0.113.9")
		self.assertEqual(alert.reference_doctype, code_scan.FINDING)
		attempt = frappe.get_all("API Attempt", fields=["kind", "method", "stopped", "ip_address"])[0]
		self.assertEqual((attempt.kind, attempt.method, attempt.stopped), ("Injection Attempt", METHOD, 0))
		self.assertTrue(finding)

	def test_attack_without_a_finding_is_high(self):
		self.call("leaky_app.api.other", q="__import__('os')")
		[alert] = self.alerts("Injection Attempt")
		self.assertEqual(alert.severity, "High")
		self.assertIn("Python code attempt", alert.subject)

	def test_one_alert_per_ip_then_only_logs(self):
		for i in range(5):
			self.call(order_id=f"{i}' or '1'='1")
		self.assertEqual(len(self.alerts("Injection Attempt")), 1)
		self.assertEqual(frappe.db.count("API Attempt"), 5)
		self.call(ip="198.51.100.7", order_id="x' or '1'='1")
		self.assertEqual(len(self.alerts("Injection Attempt")), 2)

	def test_logging_stops_at_the_limit(self):
		with patch.object(firewall, "LOG_LIMIT", 3):
			for i in range(6):
				self.call(order_id=f"{i}' or '1'='1")
		self.assertEqual(frappe.db.count("API Attempt"), 3)

	def test_a_normal_call_goes_through(self):
		self.call(order_id="SO-0001")
		self.assertEqual(frappe.db.count("API Attempt"), 0)


class TestBlocking(FirewallCase):
	def test_blocked_method_is_refused_and_alerted(self):
		finding = self.add_finding()
		code_scan.block_method(finding)
		with self.assertRaises(firewall.BlockedByDefender):
			self.call(order_id="SO-0001")
		[alert] = self.alerts("Blocked Call")
		self.assertEqual(alert.subject, "Blocked a call to order_status() from 203.0.113.9")
		self.assertEqual(frappe.db.get_value("API Attempt", {}, "stopped"), 1)
		# Other methods still run.
		self.call("leaky_app.api.calculate", expression="2")

	def test_unblocking_lets_calls_through(self):
		code_scan.block_method(self.add_finding())
		code_scan.unblock_method(METHOD)
		self.call(order_id="SO-0001")
		self.assertEqual(self.alerts("Blocked Call"), [])

	def test_v2_and_cmd_calls_are_blocked_too(self):
		code_scan.block_method(self.add_finding())
		frappe.local.request = SimpleNamespace(path=f"/api/v2/method/{METHOD}")
		frappe.local.form_dict = frappe._dict()
		self.assertRaises(firewall.BlockedByDefender, firewall.before_request)
		frappe.local.request = SimpleNamespace(path="/")
		frappe.local.form_dict = frappe._dict(cmd=METHOD)
		self.assertRaises(firewall.BlockedByDefender, firewall.before_request)

	def test_only_module_methods_of_a_custom_app_can_be_blocked(self):
		self.add_finding()
		document_method = frappe.db.get_value(code_scan.FINDING, {"function": "close"})
		self.assertRaises(frappe.ValidationError, code_scan.block_method, document_method)

	def test_a_broken_check_never_blocks(self):
		with patch.object(firewall, "blocked_methods", side_effect=RuntimeError("redis down")):
			self.call(order_id="x' or '1'='1")  # no exception


class TestFinding(FirewallCase):
	def test_reach_and_method(self):
		found = {
			(f.function, f.rule): f for f in code_scan.scan_source(LEAKY, "leaky_app", "leaky_app/api.py")
		}
		sql = found[("order_status", "sql-injection")]
		self.assertEqual((sql.reach, sql.method), ("internet", METHOD))
		run = found[("calculate", "code-from-input")]
		self.assertEqual((run.reach, run.method), ("signed-in", "leaky_app.api.calculate"))
		doc = found[("close", "missing-permission-check")]
		self.assertEqual((doc.reach, doc.method), ("readers", ""))

	def test_suggested_fixes(self):
		lines = LEAKY.splitlines()
		line = next(i for i, l in enumerate(lines, 1) if "frappe.db.sql" in l)
		fix = code_scan._fix_lines("sql-injection", lines, line, "internet")
		added = [r["text"].strip() for r in fix if r["type"] == "+"]
		self.assertIn("def order_status(order_id: str):", added)
		self.assertIn(
			'return frappe.get_all("Sales Order", filters={"name": order_id}, fields=["status"], as_list=True)',
			added,
		)
		guest = code_scan._fix_lines("guest-api", lines, line - 1)
		self.assertEqual(guest[1]["text"], "@frappe.whitelist()")
		secret = code_scan._fix_lines(
			"hardcoded-secret", ['STRIPE_KEY = "' + "sk_" + "live_" + 'abcdefghijklmnopqrst"'], 1
		)
		self.assertNotIn("abcdefghijklmnopqrst", secret[0]["text"])
		self.assertEqual(secret[1]["text"], 'STRIPE_KEY = frappe.conf.get("stripe_key")')

	def test_context_stays_inside_the_app(self):
		self.assertEqual(
			code_scan._context("frappe_defender", "../../sites/common_site_config.json", 1, "sql-injection"),
			([], []),
		)
		self.assertEqual(
			code_scan._context("frappe_defender", "../../../etc/passwd", 1, "sql-injection"), ([], [])
		)
		shown, _ = code_scan._context("frappe_defender", "frappe_defender/firewall.py", 1, "sql-injection")
		self.assertTrue(shown and shown[0]["line"] == 1 and shown[0]["hit"])
