import frappe

from frappe_defender.secret_inventory import get_salt

# The app was called Watchtower (package `watchtower`) before it became Frappe Defender.
OLD_APP, OLD_MODULE, OLD_SETTINGS = "watchtower", "Watchtower", "Watchtower Settings"
APP, MODULE, SETTINGS = "frappe_defender", "Frappe Defender", "Defender Settings"
# Records that point at a document by (doctype column, name column).
HISTORY = [
	("Version", "ref_doctype", "docname"),
	("Comment", "reference_doctype", "reference_name"),
	("Activity Log", "reference_doctype", "reference_name"),
	("Security Alert", "reference_doctype", "reference_name"),
	("Notification Log", "document_type", "document_name"),
	("Error Log", "reference_doctype", "reference_name"),
]


def before_install():
	"""On a site that ran Watchtower, move its data over before the new DocTypes sync.

	Alerts, scans, secrets, findings and blocked methods keep their tables. Settings, including
	the fingerprint salt and the Telegram token, move to Defender Settings."""
	if frappe.db.exists("Module Def", OLD_MODULE):
		move_from_watchtower()


def move_from_watchtower():
	singles, auth = frappe.qb.Table("tabSingles"), frappe.qb.Table("__Auth")
	frappe.qb.update(singles).set(singles.doctype, SETTINGS).where(singles.doctype == OLD_SETTINGS).run()
	# A single keeps its own name among its values.
	frappe.qb.update(singles).set(singles.value, SETTINGS).where(
		(singles.doctype == SETTINGS) & (singles.value == OLD_SETTINGS)
	).run()
	frappe.qb.update(auth).set(auth.doctype, SETTINGS).set(auth.name, SETTINGS).where(
		auth.doctype == OLD_SETTINGS
	).run()
	for doctype, type_col, name_col in HISTORY:
		if not frappe.db.table_exists(doctype):
			continue
		t = frappe.qb.DocType(doctype)
		frappe.qb.update(t).set(t[type_col], SETTINGS).set(t[name_col], SETTINGS).where(
			(t[type_col] == OLD_SETTINGS) & (t[name_col] == OLD_SETTINGS)
		).run()

	# The old settings DocType goes; the new one syncs from the app. Its data already moved.
	for child in ("DocField", "DocPerm", "DocType Action", "DocType Link", "DocType State"):
		frappe.db.delete(child, {"parent": OLD_SETTINGS, "parenttype": "DocType"})
	frappe.db.delete("DocType", {"name": OLD_SETTINGS})

	doctype = frappe.qb.DocType("DocType")
	frappe.qb.update(doctype).set(doctype.module, MODULE).where(doctype.module == OLD_MODULE).run()
	if frappe.db.table_exists("Notification Log"):
		frappe.db.set_value("Notification Log", {"app": OLD_APP}, "app", APP, update_modified=False)

	# The rail and sidebar entries come back under the new name when the app syncs.
	frappe.delete_doc_if_exists("Dock", OLD_APP, force=True)
	frappe.delete_doc_if_exists("Sidebar", OLD_MODULE, force=True)
	item = frappe.qb.DocType("Dock Item")
	if frappe.db.table_exists("Dock Item"):
		frappe.qb.update(item).set(item.link_to, MODULE).set(item.title, MODULE).where(
			(item.link_type == "Sidebar") & (item.link_to == OLD_MODULE)
		).run()
	if frappe.db.table_exists("Sidebar Item"):
		side = frappe.qb.DocType("Sidebar Item")
		frappe.qb.update(side).set(side.link_to, SETTINGS).where(side.link_to == OLD_SETTINGS).run()
	for job in frappe.get_all(
		"Scheduled Job Type", filters={"method": ["like", f"{OLD_APP}.%"]}, pluck="name"
	):
		frappe.delete_doc("Scheduled Job Type", job, force=True, ignore_permissions=True)

	frappe.db.delete("Module Def", {"name": OLD_MODULE})
	from frappe.installer import remove_from_installed_apps

	if OLD_APP in frappe.get_installed_apps():
		remove_from_installed_apps(OLD_APP)
	frappe.clear_cache()


def apply_setting_defaults():
	"""Give every Frappe Defender setting its default, unless the site already saved a value.

	New detectors add new settings; this switches them on for sites that installed earlier."""
	settings = "Defender Settings"
	singles = frappe.qb.Table("tabSingles")
	saved = set(
		frappe.qb.from_(singles).select(singles.field).where(singles.doctype == settings).run(pluck=True)
	)
	for df in frappe.get_meta(settings).fields:
		if df.default is not None and df.fieldname not in saved and df.fieldtype not in ("Password",):
			frappe.db.set_single_value(settings, df.fieldname, df.default)
	frappe.clear_document_cache(settings, settings)


def after_install():
	apply_setting_defaults()
	get_salt()
	if not frappe.in_test:
		frappe.enqueue("frappe_defender.secret_inventory.refresh", queue="long", enqueue_after_commit=True)
		frappe.enqueue("frappe_defender.tasks.run_scan", queue="long", enqueue_after_commit=True)


def before_uninstall():
	"""Removing Frappe Defender ends the monitoring, so tell the alert channels first."""
	from frappe_defender.alerts import raise_alert
	from frappe_defender.detectors import actor, ip

	try:
		raise_alert(
			"Settings Weakened",
			"Critical",
			f"Frappe Defender is being uninstalled from {frappe.local.site} by {actor()}",
			details=(
				"After this, nothing on this site watches for new admins, API keys, scripts or "
				"webhooks. If you did not plan this, check who has System Manager and server access."
			),
			user=frappe.session.user,
			ip_address=ip(),
			deliver_now=True,
		)
	except Exception:
		# Never stop an uninstall.
		frappe.log_error(title="Frappe Defender: uninstall warning failed")
