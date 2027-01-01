"""Attack detectors.

Each module watches one family of attacks on Frappe sites and turns what it sees into
a Security Alert. To cover a new attack:

1. Write a small function here that takes ``(doc, method=None)``, returns early when
   ``skip(toggle)`` says so, and calls ``raise_alert``.
2. Add it to ``doc_events`` in hooks.py.
3. Add its alert type to Security Alert and to ``attack.ATTACK_TYPES`` if it should count
   towards the "Possible attack in progress" pattern.
"""

import frappe

from frappe_defender.utils import is_setup_run, setting_on


def skip(toggle: str | None = None) -> bool:
	"""True when Frappe Defender should stay quiet: during install, migrate, import, or with the toggle off."""
	if is_setup_run() or frappe.flags.in_import:
		return True
	return bool(toggle) and not setting_on(toggle)


def burst(key: str, window_minutes: int, threshold: int) -> int:
	"""Count an event in a sliding bucket. Returns the count once, when it first reaches the threshold."""
	cache_key = f"frappe_defender:burst:{key}"
	count = frappe.cache.incrby(frappe.cache.make_key(cache_key), 1)
	if count == 1:
		frappe.cache.expire_key(cache_key, window_minutes * 60)
	return count if count == threshold else 0


def actor() -> str:
	return frappe.utils.get_user_display_id(frappe.session.user)


def ip() -> str | None:
	return getattr(frappe.local, "request_ip", None)
