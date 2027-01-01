"""Suggested fixes follow Frappe's guidance: frappe.get_list / get_all over raw SQL, parameters
when SQL stays, type hints on whitelisted arguments, and has_permission over ignore_permissions."""

from textwrap import dedent

from frappe.tests import IntegrationTestCase

from watchtower import code_scan
from watchtower.code_fix import suggest


def fix(code: str, rule: str, marker: str, reach: str = "signed-in") -> tuple[list[str], list[str]]:
	lines = dedent(code).strip("\n").splitlines()
	line = next(i for i, l in enumerate(lines, 1) if marker in l)
	rows = suggest(rule, lines, line, reach)
	return [r["text"].strip() for r in rows if r["type"] == "-"], [
		r["text"].strip() for r in rows if r["type"] == "+"
	]


class TestSqlFixes(IntegrationTestCase):
	def test_signed_in_read_becomes_get_list(self):
		removed, added = fix(
			"""
			@frappe.whitelist()
			def orders(customer, status):
				return frappe.db.sql(\"\"\"select name, grand_total from `tabSales Order`
					where customer = '{0}' and status != '{1}' order by creation desc limit 20\"\"\".format(customer, status), as_dict=True)
			""",
			"sql-injection",
			"frappe.db.sql",
		)
		self.assertEqual(len(removed), 3)  # the def line and both lines of the query
		self.assertIn("def orders(customer: str, status: str):", added)
		self.assertIn("return frappe.get_list(", added)
		self.assertIn('filters={"customer": customer, "status": ["!=", status]},', added)
		self.assertIn('order_by="creation desc",', added)
		self.assertIn("limit=20,", added)
		self.assertNotIn("as_list=True,", added)

	def test_guest_read_uses_get_all_with_a_note(self):
		_, added = fix(
			"""
			@frappe.whitelist(allow_guest=True)
			def status(order_id):
				return frappe.db.sql(f"select status from `tabSales Order` where name = '{order_id}'")
			""",
			"sql-injection",
			"frappe.db.sql",
			reach="internet",
		)
		self.assertIn(
			'return frappe.get_all("Sales Order", filters={"name": order_id}, fields=["status"], as_list=True)',
			added,
		)
		self.assertTrue(any("no read permission" in a for a in added))

	def test_aggregate_keeps_sql_with_parameters(self):
		_, added = fix(
			"""
			@frappe.whitelist()
			def totals(customer: str):
				return frappe.db.sql(f"select sum(grand_total) from `tabSales Invoice` where customer = '{customer}' group by customer")
			""",
			"sql-injection",
			"frappe.db.sql",
		)
		self.assertIn(
			'return frappe.db.sql("select sum(grand_total) from `tabSales Invoice` where customer = %(customer)s group by customer", {"customer": customer})',
			added,
		)
		self.assertFalse(any(a.startswith("def ") for a in added))  # already hinted

	def test_pasted_sql_pieces_get_no_diff(self):
		# Fixed SQL pieces pasted in with values passed separately: a person must rewrite it with frappe.qb.
		self.assertEqual(
			fix(
				"""
				def get_data(filters):
					return frappe.db.sql(\"\"\"select name from `tabQuotation` where {conditions}\"\"\".format(conditions=" and ".join(c)), values, as_dict=True)
				""",
				"sql-injection",
				"frappe.db.sql",
				reach="none",
			),
			([], []),
		)

	def test_parameterised_join_gets_no_diff(self):
		self.assertEqual(
			fix(
				"""
				@frappe.whitelist()
				def payments(targets):
					return frappe.db.sql("select pe.name from `tabPayment Entry` pe inner join `tabPayment Entry Reference` r on r.parent = pe.name where r.reference_name in %(t)s", {"t": targets})
				""",
				"raw-sql-in-api",
				"frappe.db.sql",
			),
			([], []),
		)

	def test_raw_select_becomes_get_list(self):
		_, added = fix(
			"""
			@frappe.whitelist()
			def item(item: str):
				return frappe.db.sql("select name, item_name from `tabItem` where name = %s", item, as_dict=1)
			""",
			"raw-sql-in-api",
			"frappe.db.sql",
		)
		self.assertIn(
			'return frappe.get_list("Item", filters={"name": item}, fields=["name", "item_name"])', added
		)


class TestPermissionFixes(IntegrationTestCase):
	def test_document_write_gets_has_permission_and_get_list(self):
		removed, added = fix(
			"""
			@frappe.whitelist()
			def close(name):
				frappe.db.set_value("ToDo", name, "status", "Closed")
				return frappe.get_all("ToDo", filters={"name": name}, ignore_permissions=True)
			""",
			"missing-permission-check",
			"def close",
		)
		self.assertEqual(
			added,
			[
				'frappe.has_permission("ToDo", "write", name, throw=True)',
				'return frappe.get_list("ToDo", filters={"name": name})',
			],
		)
		self.assertEqual(len(removed), 1)

	def test_save_drops_ignore_permissions(self):
		_, added = fix(
			"""
			@frappe.whitelist()
			def update(name, phone):
				doc = frappe.get_doc("Customer", name)
				doc.phone = phone
				doc.save(ignore_permissions=True)
			""",
			"missing-permission-check",
			"def update",
		)
		self.assertEqual(
			added, ['frappe.has_permission("Customer", "write", name, throw=True)', "doc.save()"]
		)

	def test_document_method_checks_itself(self):
		_, added = fix(
			"""
			class Shipment:
				@frappe.whitelist()
				def pack(self):
					\"\"\"Build the pack.\"\"\"
					frappe.db.set_value("ToDo", self.todo, "status", "Open", update_modified=False)
			""",
			"missing-permission-check",
			"def pack",
			reach="readers",
		)
		self.assertEqual(added, ['self.check_permission("write")'])


class TestRulesMatchTheDocType(IntegrationTestCase):
	def test_every_rule_can_be_saved(self):
		import frappe

		options = frappe.get_meta(code_scan.FINDING).get_field("rule").options.split("\n")
		self.assertEqual(sorted(options), sorted(code_scan.RULES))


class TestRawSqlRule(IntegrationTestCase):
	def scan(self, code):
		return {
			f.rule: f.severity for f in code_scan.scan_source(dedent(code), "leaky_app", "leaky_app/api.py")
		}

	def test_raw_select_in_api_is_flagged(self):
		self.assertEqual(
			self.scan(
				"""
				import frappe
				@frappe.whitelist()
				def item(name: str):
					return frappe.db.sql("select * from tabItem where name = %s", name)
				"""
			),
			{"raw-sql-in-api": "Low"},
		)

	def test_guest_raw_select_is_medium(self):
		found = self.scan(
			"""
			import frappe
			@frappe.whitelist(allow_guest=True)
			def item(name: str):
				return frappe.db.sql("select item_name from tabItem where name = %s", name)
			"""
		)
		self.assertEqual(found["raw-sql-in-api"], "Medium")

	def test_checked_caller_is_not_a_permission_hole(self):
		found = self.scan(
			"""
			import frappe
			@frappe.whitelist()
			def item(name: str):
				frappe.only_for("Stock User")
				return frappe.db.sql("select * from tabItem where name = %s", name)
			"""
		)
		# No permission finding; the raw SQL is still pointed out as Frappe's guideline.
		self.assertEqual(found, {"raw-sql": "Low"})


class TestFrappeGuidelines(IntegrationTestCase):
	def scan(self, code):
		return {
			f.rule: (f.severity, f.detail)
			for f in code_scan.scan_source(dedent(code), "leaky_app", "leaky_app/api.py")
		}

	def test_every_rule_belongs_to_a_guideline(self):
		self.assertEqual(set(code_scan.GUIDELINE_OF), set(code_scan.RULES))

	def test_internal_raw_sql_is_pointed_out(self):
		found = self.scan(
			"""
			import frappe
			def helper(name):
				frappe.db.sql("delete from `tabToDo` where reference_name = %s", name)
			"""
		)
		self.assertEqual(found, {"raw-sql": ("Low", "A delete: frappe.db.delete")})

	def test_untyped_arguments_are_pointed_out(self):
		found = self.scan(
			"""
			import frappe
			@frappe.whitelist()
			def search(txt, page=1, exact=False, customer: str = None):
				return frappe.get_list("Item", filters={"item_name": ["like", txt]})
			"""
		)
		self.assertEqual(found, {"missing-type-hints": ("Low", "No hint on txt, page, exact")})
		_, added = fix(
			"""
			@frappe.whitelist()
			def search(txt, page=1, exact=False, customer: str = None):
				return []
			""",
			"missing-type-hints",
			"def search",
		)
		self.assertEqual(
			added, ["def search(txt: str, page: int = 1, exact: bool = False, customer: str = None):"]
		)

	def test_guidance_findings_do_not_alert(self):
		from unittest.mock import patch

		import frappe

		with patch("watchtower.alerts.raise_alert") as raise_alert:
			code_scan._alert(
				[
					frappe._dict(rule="raw-sql", severity="Low"),
					frappe._dict(rule="missing-type-hints", severity="Low"),
				]
			)
		raise_alert.assert_not_called()


class TestWriteFixes(IntegrationTestCase):
	def test_update_becomes_set_value(self):
		_, added = fix(
			"""
			def rename(name, title):
				frappe.db.sql("update `tabToDo` set description = %(t)s, priority = 'High' where name = %(n)s", {"t": title, "n": name})
			""",
			"raw-sql",
			"frappe.db.sql",
			reach="none",
		)
		self.assertEqual(
			added,
			[
				'frappe.db.set_value("ToDo", name, {"description": title, "priority": "High"}, update_modified=False)'
			],
		)

	def test_delete_becomes_db_delete(self):
		_, added = fix(
			"""
			def purge(name):
				frappe.db.sql("delete from `tabToDo` where reference_name = %s", name)
			""",
			"raw-sql",
			"frappe.db.sql",
			reach="none",
		)
		self.assertEqual(added, ['frappe.db.delete("ToDo", {"reference_name": name})'])

	def test_sql_list_becomes_pluck(self):
		_, added = fix(
			"""
			def codes(invoice):
				return frappe.db.sql_list("select distinct gst_hsn_code from `tabSales Invoice Item` where parent = %s and ifnull(gst_hsn_code, '') != ''", invoice)
			""",
			"raw-sql",
			"frappe.db.sql_list",
			reach="none",
		)
		self.assertIn('filters={"parent": invoice, "gst_hsn_code": ["is", "set"]},', added)
		self.assertIn('pluck="gst_hsn_code",', added)
		self.assertIn("distinct=True,", added)

	def test_framework_tables_and_unbounded_deletes_are_left_alone(self):
		for code in (
			'def n(p):\n\treturn frappe.db.sql("select current from tabSeries where name = %s", p)',
			'def wipe():\n\tfrappe.db.sql("delete from `tabToDo`")',
		):
			with self.subTest(code=code):
				self.assertEqual(suggest("raw-sql", code.splitlines(), 2, "none"), [])
