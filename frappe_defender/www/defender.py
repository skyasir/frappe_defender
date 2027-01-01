from urllib.parse import quote

import frappe
from frappe import _

no_cache = 1


def get_context(context):
	if frappe.session.user == "Guest":
		path = frappe.request.path if getattr(frappe, "request", None) else "/defender"
		frappe.local.flags.redirect_location = f"/login?redirect-to={quote(path)}"
		raise frappe.Redirect
	if "System Manager" not in frappe.get_roles():
		raise frappe.PermissionError(_("Frappe Defender is only for System Managers."))

	context.boot = {
		"csrf_token": frappe.sessions.get_csrf_token(),
		"site_name": frappe.local.site,
		# For the live scan view: Frappe's realtime socket, as Desk finds it.
		"socketio_port": frappe.conf.socketio_port or 9000,
		"dev_server": bool(frappe.local.dev_server),
		"frappe_defender_user": {
			"name": frappe.session.user,
			"full_name": frappe.utils.get_fullname(frappe.session.user),
			"user_image": frappe.db.get_value("User", frappe.session.user, "user_image"),
		},
	}
	return context
