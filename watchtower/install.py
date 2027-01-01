import frappe

from watchtower.secret_inventory import get_salt


def apply_setting_defaults():
	"""Give every Watchtower setting its default, unless the site already saved a value.

	New detectors add new settings; this switches them on for sites that installed earlier."""
	settings = "Watchtower Settings"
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
		frappe.enqueue("watchtower.secret_inventory.refresh", queue="long", enqueue_after_commit=True)
		frappe.enqueue("watchtower.tasks.run_scan", queue="long", enqueue_after_commit=True)


def before_uninstall():
	"""Removing Watchtower ends the monitoring, so tell the alert channels first."""
	from watchtower.alerts import raise_alert
	from watchtower.detectors import actor, ip

	try:
		raise_alert(
			"Settings Weakened",
			"Critical",
			f"Watchtower is being uninstalled from {frappe.local.site} by {actor()}",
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
		frappe.log_error(title="Watchtower: uninstall warning failed")
