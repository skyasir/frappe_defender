"""Keeps the Stored Secret list: where every secret on the site lives and when it last changed.

Values are never stored or shown. To notice a rotation, each value is reduced to a salted
HMAC fingerprint; the salt is random per site and kept encrypted in Defender Settings.
"""

import hashlib
import hmac
import json
import re

import frappe
from frappe.utils import cint, get_datetime, getdate, now_datetime
from frappe.utils.password import get_decrypted_password, set_encrypted_password

from frappe_defender.utils import SETTINGS, get_settings

SECRET_KEY = re.compile(r"key|secret|token|passw|pwd|auth|credential|private|dsn|webhook", re.I)
NOT_SECRET = {"db_name", "db_type", "db_host", "db_port", "db_user", "host_name", "developer_mode"}
NOTES = {
	"db_password": "Managed by Frappe Cloud. Do not change it yourself: the site will stop working.",
	"encryption_key": "Rotate with Change encryption key in the Frappe Cloud dashboard, "
	"then re-enter the saved credentials.",
	"api_secret": "Regenerate from the User form (API Access → Generate Keys).",
}
SKIP_FIELDS = {(SETTINGS, "fingerprint_salt")}
SOON_DAYS = 14


def get_salt() -> bytes:
	salt = get_decrypted_password(SETTINGS, SETTINGS, "fingerprint_salt", raise_exception=False)
	if not salt:
		salt = frappe.generate_hash(length=32)
		set_encrypted_password(SETTINGS, SETTINGS, salt, "fingerprint_salt")
		frappe.db.set_single_value(SETTINGS, "fingerprint_salt", "*" * 8)
	return salt.encode()


def fingerprint(salt: bytes, value: str) -> str:
	return hmac.new(salt, value.encode(), hashlib.sha256).hexdigest()[:32]


def row_name(source: str, doctype: str | None, docname: str | None, field: str) -> str:
	return hashlib.sha1(f"{source}|{doctype}|{docname}|{field}".encode()).hexdigest()[:20]


# ------------------------------------------------------------------ Sources


def _site_config_secrets():
	path = frappe.get_site_path("site_config.json")
	try:
		with open(path) as f:
			config = json.load(f)
	except OSError, ValueError:
		return
	for key, value in config.items():
		if key in NOT_SECRET or not SECRET_KEY.search(key):
			continue
		if not isinstance(value, str) or not value:
			continue
		yield {
			"source": "Site Config",
			"location": f"site_config.json → {key}",
			"fieldname": key,
			"value": value,
			"note": NOTES.get(key, "Rotate at the provider, then update site_config.json."),
		}


def _password_field_secrets():
	auth = frappe.qb.Table("__Auth")
	rows = (
		frappe.qb.from_(auth)
		.select(auth.doctype, auth.name, auth.fieldname)
		.where(auth.encrypted == 1)
		.run(as_dict=True)
	)
	for row in rows:
		if (row.doctype, row.fieldname) in SKIP_FIELDS:
			continue
		value = get_decrypted_password(row.doctype, row.name, row.fieldname, raise_exception=False)
		yield {
			"source": "Password Field",
			"location": f"{row.doctype} → {row.name} → {row.fieldname}",
			"reference_doctype": row.doctype if frappe.db.exists("DocType", row.doctype) else None,
			"reference_name": row.name,
			"fieldname": row.fieldname,
			"value": value,
			"note": NOTES.get(row.fieldname, "Rotate at the provider, then paste the new value here.")
			if value
			else "Could not decrypt. Was the encryption key changed? Re-enter this value.",
		}


# ------------------------------------------------------------------ Status


def status_for(last_changed, first_seen, rotation_days: int, unchanged_since) -> str:
	now = now_datetime()
	if unchanged_since and (not last_changed or getdate(last_changed) < getdate(unchanged_since)):
		return "Rotate Now"
	# Without a seen change, first_seen is the youngest the value can be.
	age_from = get_datetime(last_changed or first_seen)
	age = (now - age_from).days
	if age >= rotation_days:
		return "Rotate Now"
	if not last_changed:
		return "Not Tracked Yet"
	if age >= rotation_days - SOON_DAYS:
		return "Rotate Soon"
	return "OK"


# ------------------------------------------------------------------ Refresh


def refresh():
	settings = get_settings()
	rotation_days = cint(settings.rotation_days) or 90
	unchanged_since = settings.rotate_if_unchanged_since
	salt = get_salt()
	now = now_datetime()
	seen = set()

	for item in [*_site_config_secrets(), *_password_field_secrets()]:
		value = item.pop("value")
		name = row_name(
			item["source"], item.get("reference_doctype"), item.get("reference_name"), item["fieldname"]
		)
		seen.add(name)
		print_ = fingerprint(salt, value) if value else ""
		existing = frappe.db.get_value(
			"Stored Secret", name, ["fingerprint", "first_seen", "last_changed"], as_dict=True
		)

		if not existing:
			doc = frappe.new_doc("Stored Secret")
			doc.update(item)
			doc.fingerprint = print_
			doc.first_seen = now
			doc.last_checked = now
			doc.still_present = 1
			doc.status = status_for(None, now, rotation_days, unchanged_since)
			doc.insert(ignore_permissions=True, set_name=name)
			continue

		last_changed = existing.last_changed
		if print_ and existing.fingerprint and print_ != existing.fingerprint:
			last_changed = now
		frappe.db.set_value(
			"Stored Secret",
			name,
			{
				**item,
				"fingerprint": print_ or existing.fingerprint,
				"last_changed": last_changed,
				"last_checked": now,
				"still_present": 1,
				"status": status_for(last_changed, existing.first_seen, rotation_days, unchanged_since),
			},
			update_modified=False,
		)

	gone = frappe.get_all(
		"Stored Secret", filters={"name": ("not in", seen or [""]), "still_present": 1}, pluck="name"
	)
	for name in gone:
		frappe.db.set_value(
			"Stored Secret",
			name,
			{"still_present": 0, "status": "OK", "last_checked": now},
			update_modified=False,
		)


@frappe.whitelist(methods=["POST"])
def refresh_now():
	frappe.only_for("System Manager")
	frappe.enqueue(
		"frappe_defender.secret_inventory.refresh", queue="long", job_id="frappe_defender:refresh", deduplicate=True
	)
	return "queued"
