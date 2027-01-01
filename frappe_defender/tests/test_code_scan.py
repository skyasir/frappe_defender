"""The app code scan, and the ways Frappe Defender guards itself.

The scan tests feed sample source to scan_source, so no app is needed. The run tests swap
scan_app for a fake app whose code changes between runs, like a deploy would.
"""

from textwrap import dedent
from unittest.mock import patch

import frappe
from frappe.tests import IntegrationTestCase

from frappe_defender import code_scan
from frappe_defender.tests.test_detectors import clear_counters
from frappe_defender.utils import never_blocks

# Built at runtime so no key-like string sits in the repository.
FAKE_PROVIDER_KEY = "sk_" + "live_" + "51HxAbCdEfGhIjKlMnOpQrSt"


def scan(code: str):
	return code_scan.scan_source(dedent(code), "leaky_app", "leaky_app/api.py")


def rules(code: str) -> dict[str, str]:
	return {f.rule: f.severity for f in scan(code)}


class TestRules(IntegrationTestCase):
	def test_sql_from_arguments_is_critical(self):
		found = rules(
			"""
			import frappe
			@frappe.whitelist()
			def search(name):
				return frappe.db.sql(f"select * from tabCustomer where name = '{name}'")
			"""
		)
		self.assertEqual(found["sql-injection"], "Critical")

	def test_sql_with_format_and_concat(self):
		for query in ('"select %s" % name', '"select " + name', '"select {}".format(name)'):
			found = rules(f"import frappe\n@frappe.whitelist()\ndef f(name):\n\tfrappe.db.sql({query})\n")
			self.assertEqual(found.get("sql-injection"), "Critical", query)

	def test_parameterised_sql_is_fine(self):
		found = rules(
			"""
			import frappe
			@frappe.whitelist()
			def search(name):
				frappe.only_for("Sales User")
				return frappe.db.sql("select * from tabCustomer where name = %(name)s", {"name": name})
			"""
		)
		self.assertNotIn("sql-injection", found)

	def test_sql_outside_an_api_is_medium(self):
		found = rules(
			"""
			import frappe
			def report(table):
				return frappe.db.sql(f"select count(*) from `tab{table}`")
			"""
		)
		self.assertEqual(found["sql-injection"], "Medium")

	def test_fixed_where_clause_with_values_is_low(self):
		found = rules(
			"""
			import frappe
			def execute(filters):
				conditions = ["docstatus = 1"]
				if filters.get("status"):
					conditions.append("status = %(status)s")
				return frappe.db.sql(
					"select name from tabToDo where {0}".format(" and ".join(conditions)), filters, as_dict=True
				)
			"""
		)
		self.assertEqual(found["sql-injection"], "Low")

	def test_document_method_is_medium(self):
		found = rules(
			"""
			import frappe
			from frappe.model.document import Document
			class Shipment(Document):
				@frappe.whitelist()
				def build_pack(self):
					frappe.get_doc({"doctype": "File"}).insert(ignore_permissions=True)
			"""
		)
		self.assertEqual(found["missing-permission-check"], "Medium")

	def test_guest_method_that_writes_is_high(self):
		found = rules(
			"""
			import frappe
			@frappe.whitelist(allow_guest=True)
			def signup(email):
				frappe.get_doc({"doctype": "Lead", "email_id": email}).insert(ignore_permissions=True)
			"""
		)
		self.assertEqual(found["guest-api"], "High")

	def test_read_only_guest_method_is_low(self):
		found = rules(
			"""
			import frappe
			@frappe.whitelist(allow_guest=True)
			def ping():
				return "pong"
			"""
		)
		self.assertEqual(found["guest-api"], "Low")

	def test_ignore_permissions_without_a_check(self):
		code = """
			import frappe
			@frappe.whitelist()
			def close(name):
				{check}
				frappe.get_doc("ToDo", name).db_set("status", "Closed")
				frappe.get_all("ToDo", ignore_permissions=True)
			"""
		self.assertEqual(rules(code.format(check="pass"))["missing-permission-check"], "High")
		self.assertNotIn(
			"missing-permission-check", rules(code.format(check='frappe.only_for("System Manager")'))
		)

	def test_eval_of_input_is_critical(self):
		found = rules(
			"""
			import frappe
			@frappe.whitelist()
			def calc(expr):
				return eval(expr)
			"""
		)
		self.assertEqual(found["code-from-input"], "Critical")

	def test_shell_command(self):
		found = rules(
			"""
			import os, frappe
			@frappe.whitelist()
			def backup():
				os.system("tar czf /tmp/x.tgz sites")
			"""
		)
		self.assertEqual(found["code-from-input"], "High")

	def test_get_doc_from_request(self):
		found = rules(
			"""
			import frappe
			@frappe.whitelist()
			def create(data):
				frappe.only_for("Sales User")
				return frappe.get_doc(data).insert()
			"""
		)
		self.assertEqual(found["mass-assignment"], "Medium")

	def test_get_doc_from_parsed_json(self):
		found = rules(
			"""
			import frappe
			@frappe.whitelist()
			def update(data):
				frappe.only_for("Sales User")
				frappe.get_doc(frappe.parse_json(data)).save(ignore_permissions=True)
			"""
		)
		self.assertEqual(found["mass-assignment"], "High")

	def test_get_doc_by_name_is_fine(self):
		found = rules(
			"""
			import frappe
			@frappe.whitelist()
			def read(name):
				frappe.only_for("Sales User")
				return frappe.get_doc("ToDo", name).as_dict()
			"""
		)
		self.assertNotIn("mass-assignment", found)

	def test_fetching_the_callers_url(self):
		found = rules(
			"""
			import frappe, requests
			@frappe.whitelist()
			def preview(url):
				frappe.only_for("Sales User")
				return requests.get(url).text
			"""
		)
		self.assertEqual(found["ssrf"], "High")

	def test_secrets_are_found_and_masked(self):
		findings = scan(
			"""
			STRIPE_KEY = "{FAKE_PROVIDER_KEY}"
			api_secret = "a8f5f167f44f4964e6c998dee827110c"
			password = "changeme"
			""".replace("{FAKE_PROVIDER_KEY}", FAKE_PROVIDER_KEY)
		)
		by_line = {f.line: f for f in findings}
		self.assertEqual(by_line[2].severity, "Critical")
		self.assertEqual(by_line[3].severity, "High")
		self.assertEqual(rules(f'KEY = "{FAKE_PROVIDER_KEY}"\n')["hardcoded-secret"], "Critical")
		self.assertNotIn(4, by_line)  # a placeholder
		for f in findings:
			self.assertNotIn(FAKE_PROVIDER_KEY, f.snippet)
			self.assertNotIn("a8f5f167f44f4964e6c998dee827110c", f.snippet)

	def test_safe_code_has_no_findings(self):
		self.assertEqual(
			scan(
				"""
				import frappe
				@frappe.whitelist()
				def todos():
					return frappe.get_list("ToDo", filters={"owner": frappe.session.user})
				"""
			),
			[],
		)

	def test_fingerprint_survives_moved_lines(self):
		code = "import frappe\n@frappe.whitelist(allow_guest=True)\ndef ping():\n\treturn 1\n"
		before = scan(code)[0]
		after = scan("# a comment\n\n" + code)[0]
		self.assertNotEqual(before.line, after.line)
		self.assertEqual(before.fingerprint, after.fingerprint)

	def test_broken_file_is_skipped(self):
		self.assertEqual(scan("def broken(:\n"), [])

	def test_frappe_defender_itself_is_clean(self):
		serious = [f for f in code_scan.scan_app("frappe_defender") if f.severity in ("Critical", "High")]
		self.assertEqual(serious, [], [f"{f.rule} {f.path}:{f.line}" for f in serious])


GUEST = "import frappe\n@frappe.whitelist(allow_guest=True)\ndef {name}(email: str):\n\tfrappe.get_doc({{}}).insert(ignore_permissions=True)\n"


class TestRun(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self.addCleanup(frappe.db.rollback)
		self.addCleanup(clear_counters)
		clear_counters()
		frappe.db.delete("Security Alert")
		frappe.db.delete(code_scan.FINDING)
		frappe.db.set_single_value("Defender Settings", "code_scanned_on", None)
		self.source = GUEST.format(name="signup")
		for target, value in (
			("frappe_defender.code_scan.apps_to_scan", lambda: ["leaky_app"]),
			(
				"frappe_defender.code_scan.scan_app",
				lambda app, **kw: code_scan.scan_source(self.source, app, "leaky_app/api.py"),
			),
		):
			p = patch(target, side_effect=value)
			p.start()
			self.addCleanup(p.stop)

	def code_alerts(self):
		return frappe.get_all(
			"Security Alert", filters={"alert_type": "App Code"}, fields=["subject", "severity"]
		)

	def test_first_scan_is_a_quiet_baseline(self):
		result = code_scan.run()
		self.assertEqual(result["open"], 1)
		self.assertEqual(self.code_alerts(), [])

	def test_new_code_after_a_deploy_alerts(self):
		code_scan.run()
		self.source += GUEST.format(name="unsubscribe")
		code_scan.run()
		alerts = self.code_alerts()
		self.assertEqual(len(alerts), 1)
		self.assertEqual(alerts[0].severity, "High")
		self.assertIn("leaky_app/api.py", alerts[0].subject)

	def test_same_code_again_stays_quiet(self):
		code_scan.run()
		code_scan.run()
		self.assertEqual(self.code_alerts(), [])
		self.assertEqual(frappe.db.count(code_scan.FINDING), 1)

	def test_removed_code_is_marked_fixed_and_reopens(self):
		code_scan.run()
		self.source = "x = 1\n"
		code_scan.run()
		self.assertEqual(frappe.get_all(code_scan.FINDING, pluck="status"), ["Fixed"])
		self.source = GUEST.format(name="signup")
		code_scan.run()
		self.assertEqual(frappe.get_all(code_scan.FINDING, pluck="status"), ["Open"])

	def test_ignored_stays_ignored(self):
		code_scan.run()
		name = frappe.get_all(code_scan.FINDING, pluck="name")[0]
		code_scan.set_status(name, "Ignored")
		code_scan.run()
		self.assertEqual(frappe.db.get_value(code_scan.FINDING, name, "status"), "Ignored")
		self.assertEqual(code_scan.summary()["open"], 0)

	def test_check_fails_on_high_findings(self):
		from frappe_defender.checks import custom_app_code

		code_scan.run()
		result = custom_app_code()
		self.assertEqual(result.status, "Fail")
		self.assertEqual(result.fix_route, "/defender/code")


class TestSelfDefence(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self.addCleanup(frappe.db.rollback)
		self.addCleanup(clear_counters)
		clear_counters()
		frappe.db.delete("Security Alert")
		frappe.set_user("Administrator")

	def weakened(self):
		return frappe.get_all(
			"Security Alert",
			filters={"alert_type": "Settings Weakened"},
			fields=["subject", "details", "severity"],
		)

	def test_switching_an_alert_off_alerts(self):
		settings = frappe.get_doc("Defender Settings")
		settings.alert_on_new_user = 1
		settings.alert_email_recipients = "security@example.com\nowner@example.com"
		settings.save()
		frappe.db.delete("Security Alert")

		settings.alert_on_new_user = 0
		settings.alert_email_recipients = "owner@example.com"
		settings.save()
		[alert] = self.weakened()
		self.assertEqual(alert.severity, "Critical")
		self.assertIn("New user created was switched off", alert.details)
		self.assertIn("security@example.com", alert.details)

	def test_old_recipients_still_get_it(self):
		settings = frappe.get_doc("Defender Settings")
		settings.alert_email_recipients = "security@example.com"
		settings.save()
		settings.alert_email_recipients = "attacker@example.net"
		with (
			patch("frappe_defender.alerts.frappe.in_test", False),
			patch("frappe_defender.alerts.frappe.enqueue") as enqueue,
		):
			settings.save()
		[call] = [c for c in enqueue.call_args_list if c.args[:1] == ("frappe_defender.alerts.deliver",)]
		sent_to = call.kwargs["also_notify"]["emails"]
		self.assertEqual(sent_to, ["security@example.com"])

	def test_turning_alerts_on_stays_quiet(self):
		settings = frappe.get_doc("Defender Settings")
		settings.alert_on_new_user = 0
		settings.save()
		frappe.db.delete("Security Alert")
		settings.alert_on_new_user = 1
		settings.save()
		self.assertEqual(self.weakened(), [])

	def test_deleting_an_alert_alerts(self):
		from frappe_defender.alerts import raise_alert

		name = raise_alert("Scan", "Low", "Something to hide")
		frappe.delete_doc("Security Alert", name, ignore_permissions=True)
		[alert] = self.weakened()
		self.assertIn("A Security Alert was deleted", alert.subject)
		self.assertIn("Something to hide", alert.details)

	def test_desk_cannot_delete_alerts(self):
		self.assertFalse(frappe.get_meta("Security Alert").permissions[0].delete)

	def test_never_blocks_logs_and_carries_on(self):
		@never_blocks
		def broken(doc, method=None):
			raise ValueError("bug")

		before = frappe.db.count("Error Log")
		self.assertIsNone(broken(None))
		self.assertEqual(frappe.db.count("Error Log"), before + 1)
