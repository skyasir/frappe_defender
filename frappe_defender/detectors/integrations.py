"""Data leaving the site, and new ways in.

A Webhook sends documents to any URL on every save: a quiet way to copy data out.
OAuth clients, social login keys and LDAP let someone sign in without a password here.
"""

from urllib.parse import urlparse

from frappe.utils import cint

from frappe_defender.alerts import raise_alert
from frappe_defender.detectors import actor, ip, skip
from frappe_defender.utils import never_blocks


def _changed(doc, *fields) -> bool:
	return bool(doc.flags.in_insert) or any(doc.has_value_changed(f) for f in fields)


@never_blocks
def webhook_on_update(doc, method=None):
	if skip("alert_on_integrations") or not cint(doc.enabled):
		return
	if not _changed(doc, "request_url", "enabled", "webhook_doctype", "webhook_data", "webhook_json"):
		return
	# The host only: a full webhook URL can itself carry a token.
	host = urlparse(doc.request_url or "").hostname or "unknown host"
	raise_alert(
		"Integration Change",
		"High",
		f"Webhook {'added' if doc.flags.in_insert else 'changed'}: {doc.webhook_doctype} data goes to {host}",
		details=(
			f"Every {doc.webhook_docevent or 'change'} on {doc.webhook_doctype} is sent to {host}.\n"
			f"Set up by {actor()}. If you do not know this host, disable the webhook now."
		),
		ip_address=ip(),
		reference_doctype=doc.doctype,
		reference_name=doc.name,
	)


@never_blocks
def social_login_key_on_update(doc, method=None):
	if skip("alert_on_integrations") or not cint(doc.enable_social_login):
		return
	if not _changed(doc, "enable_social_login", "client_id", "base_url", "authorize_url"):
		return
	raise_alert(
		"Integration Change",
		"High",
		f"Social login {doc.provider_name or doc.name} turned on by {actor()}",
		details="Users can now sign in through this provider. Check the provider and its settings are yours.",
		ip_address=ip(),
		reference_doctype=doc.doctype,
		reference_name=doc.name,
	)


@never_blocks
def oauth_client_on_update(doc, method=None):
	if skip("alert_on_integrations") or not _changed(doc, "redirect_uris", "scopes", "skip_authorization"):
		return
	raise_alert(
		"Integration Change",
		"High",
		f"OAuth client {doc.app_name or doc.name} {'added' if doc.flags.in_insert else 'changed'} by {actor()}",
		details=(
			"An OAuth client can get access tokens for users of this site."
			+ ("\nIt skips the consent screen." if cint(doc.skip_authorization) else "")
		),
		ip_address=ip(),
		reference_doctype=doc.doctype,
		reference_name=doc.name,
	)


@never_blocks
def ldap_settings_on_update(doc, method=None):
	if skip("alert_on_integrations") or not cint(doc.enabled):
		return
	if not _changed(doc, "enabled", "ldap_server_url", "default_role"):
		return
	host = urlparse(doc.ldap_server_url or "").hostname or "unknown server"
	raise_alert(
		"Integration Change",
		"High",
		f"LDAP login pointed at {host} by {actor()}",
		details=f"Users can sign in with accounts from {host}, with default role {doc.default_role or 'none'}.",
		ip_address=ip(),
		reference_doctype=doc.doctype,
		reference_name=doc.name,
	)
