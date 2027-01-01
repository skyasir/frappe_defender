"""Data being taken or destroyed, and dangerous files.

- Bulk export: many report or data exports by one user in a short time.
- Bulk deletion: many documents deleted by one user in a short time (sabotage or ransom).
- Risky uploads: public files a browser would run, such as HTML, SVG or JavaScript.
- Machine speed: one user changing documents faster than a person can, which is how
  scripts and AI agents behave once they have a key or a session.
"""

import os

import frappe
from frappe.query_builder.functions import Coalesce, Count, Max
from frappe.utils import add_to_date, now_datetime

from frappe_defender.alerts import raise_alert
from frappe_defender.detectors import actor, burst, ip, skip
from frappe_defender.utils import never_blocks

EXPORT_WINDOW, EXPORT_THRESHOLD = 10, 20
DELETE_WINDOW, DELETE_THRESHOLD = 10, 50
SPEED_WINDOW, SPEED_THRESHOLD = 1, 120
# Deleted all the time by Frappe itself, or by Frappe Defender when it clears old logs.
QUIET_DELETES = {
	"Version", "Activity Log", "Access Log", "Error Log", "Scheduled Job Log", "Email Queue",
	"Notification Log", "Route History", "Comment", "Security Alert", "Deleted Document",
	"Integration Request", "Webhook Request Log", "Submission Queue", "Prepared Report",
}  # fmt: skip
RISKY_EXTENSIONS = {
	".html", ".htm", ".xhtml", ".svg", ".js", ".mjs", ".xml", ".php", ".phtml",
	".jsp", ".asp", ".aspx", ".sh", ".py", ".exe", ".bat", ".cmd", ".ps1", ".jar",
}  # fmt: skip


def scan_exports():
	"""Every five minutes: users with many exports lately. Access Logs are written in batches,
	so a document hook would miss them; a short scheduled look does not."""
	if skip("alert_on_data_exfiltration"):
		return
	since = add_to_date(now_datetime(), minutes=-EXPORT_WINDOW)
	log = frappe.qb.DocType("Access Log")
	rows = (
		frappe.qb.from_(log)
		.select(log.user, Count("*").as_("n"), Max(log.export_from).as_("latest"))
		.where(
			(log.creation >= since)
			& ((Coalesce(log.file_type, "") != "") | (Coalesce(log.export_from, "") != ""))
		)
		.groupby(log.user)
		.having(Count("*") >= EXPORT_THRESHOLD)
		.run(as_dict=True)
	)
	for row in rows:
		cache_key = f"frappe_defender:export_alerted:{row.user}"
		if frappe.cache.get_value(cache_key):
			continue
		frappe.cache.set_value(cache_key, 1, expires_in_sec=EXPORT_WINDOW * 60)
		raise_alert(
			"Data Export",
			"High",
			f"{row.n} exports by {frappe.utils.get_user_display_id(row.user)} in {EXPORT_WINDOW} minutes",
			details=(
				f"Latest: {row.latest or 'a report'}.\n"
				"Bulk exports are how data is taken. Check this was expected."
			),
			user=row.user if frappe.db.exists("User", row.user) else None,
		)
	frappe.db.commit()  # scheduled job: nothing else commits for us


@never_blocks
def any_on_trash(doc, method=None):
	if skip("alert_on_data_exfiltration") or doc.doctype in QUIET_DELETES:
		return
	user = frappe.session.user
	if not burst(f"delete:{user}", DELETE_WINDOW, DELETE_THRESHOLD):
		return
	raise_alert(
		"Mass Deletion",
		"Critical",
		f"{DELETE_THRESHOLD} documents deleted by {actor()} in {DELETE_WINDOW} minutes",
		details=(
			f"Latest: {doc.doctype} {doc.name}.\n"
			"Deleted documents can be restored from the Deleted Document list. "
			"If this was not planned, disable the user now."
		),
		user=user if frappe.db.exists("User", user) else None,
		ip_address=ip(),
	)


@never_blocks
def file_after_insert(doc, method=None):
	if skip("alert_on_risky_files") or doc.is_folder or frappe.utils.cint(doc.is_private):
		return
	ext = os.path.splitext(doc.file_name or doc.file_url or "")[1].lower()
	if ext not in RISKY_EXTENSIONS:
		return
	guest = frappe.session.user == "Guest"
	raise_alert(
		"Risky File",
		"High" if guest else "Medium",
		f"Public {ext} file uploaded by {actor()}: {doc.file_name}",
		details=(
			"Public files can be opened by anyone. A browser runs HTML, SVG and JavaScript files, "
			"so they can be used for phishing or to steal sessions. Make it private or delete it."
		),
		ip_address=ip(),
		reference_doctype=doc.doctype,
		reference_name=doc.name,
	)


@never_blocks
def version_after_insert(doc, method=None):
	# Only count changes made through web requests: background jobs and imports are bulk by design.
	if skip("alert_on_automation_burst") or not getattr(frappe.local, "request", None):
		return
	user = frappe.session.user
	if not burst(f"speed:{user}", SPEED_WINDOW, SPEED_THRESHOLD):
		return
	raise_alert(
		"Automation Burst",
		"High",
		f"{actor()} changed {SPEED_THRESHOLD} documents in {SPEED_WINDOW} minute",
		details=(
			"That is faster than a person works. It is a script or an AI agent using this account, "
			"through an API key or a stolen session. If it is not a tool you run, disable the user "
			"and delete their API keys."
		),
		user=user,
		ip_address=ip(),
	)
