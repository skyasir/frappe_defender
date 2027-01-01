"""JavaScript added to the desk or website.

Client Scripts and website JavaScript run in every visitor's browser. An attacker can
use them to steal sessions, capture passwords or change what users see.
"""

from frappe.utils import cint

from frappe_defender.alerts import raise_alert
from frappe_defender.detectors import actor, ip, skip
from frappe_defender.utils import never_blocks

WHY = "This code runs in users' browsers. Attackers use it to steal sessions and passwords."


@never_blocks
def client_script_on_update(doc, method=None):
	if skip("alert_on_client_script") or not cint(doc.enabled):
		return
	if (
		not doc.flags.in_insert
		and not doc.has_value_changed("script")
		and not doc.has_value_changed("enabled")
	):
		return
	raise_alert(
		"Client Script",
		"High",
		f"Client Script on {doc.dt} {'added' if doc.flags.in_insert else 'changed'} by {actor()}",
		details=f"View: {doc.view or 'Form'}. Lines: {len((doc.script or '').splitlines())}.\n{WHY}",
		ip_address=ip(),
		reference_doctype=doc.doctype,
		reference_name=doc.name,
	)


@never_blocks
def website_script_on_update(doc, method=None):
	if skip("alert_on_client_script") or not doc.has_value_changed("javascript") or not doc.javascript:
		return
	raise_alert(
		"Client Script",
		"High",
		f"Website JavaScript changed by {actor()}",
		details=f"Lines: {len(doc.javascript.splitlines())}. It runs on every page of the website.\n{WHY}",
		ip_address=ip(),
		reference_doctype=doc.doctype,
		reference_name=doc.name,
	)


@never_blocks
def custom_html_block_on_update(doc, method=None):
	if skip("alert_on_client_script") or not doc.script:
		return
	if not doc.flags.in_insert and not doc.has_value_changed("script"):
		return
	raise_alert(
		"Client Script",
		"Medium",
		f"Script in Custom HTML Block '{doc.name}' {'added' if doc.flags.in_insert else 'changed'} by {actor()}",
		details=WHY,
		ip_address=ip(),
		reference_doctype=doc.doctype,
		reference_name=doc.name,
	)
