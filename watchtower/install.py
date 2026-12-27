import frappe

from watchtower.secret_inventory import get_salt


def apply_setting_defaults():
	"""Give every Watchtower setting its default, unless the site already saved a value.

	New detectors add new settings; this switches them on for sites that installed earlier."""
	settings = "Watchtower Settings"
	saved = set(frappe.db.sql_list("select field from `tabSingles` where doctype = %s", settings))
	for df in frappe.get_meta(settings).fields:
		if df.default is not None and df.fieldname not in saved and df.fieldtype not in ("Password",):
			frappe.db.set_single_value(settings, df.fieldname, df.default)
	frappe.clear_document_cache(settings, settings)


def after_install():
	apply_setting_defaults()
	get_salt()
	if not frappe.in_test:
		frappe.enqueue("watchtower.secret_inventory.refresh", queue="long", enqueue_after_commit=True)
		frappe.enqueue("watchtower.tasks.run_scan", queue="long", enqueue_after_commit=True)
