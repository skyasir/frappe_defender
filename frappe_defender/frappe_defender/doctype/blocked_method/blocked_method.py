# Copyright (c) 2027, Yasir Shaikh and contributors
# For license information, please see license.txt

from frappe.model.document import Document


class BlockedMethod(Document):
	"""An API method Frappe Defender refuses to run until it is unblocked."""

	# begin: auto-generated types
	# This code is auto-generated. Do not modify anything in this block.

	from typing import TYPE_CHECKING

	if TYPE_CHECKING:
		from frappe.types import DF

		app: DF.Data | None
		blocked_by: DF.Link | None
		blocked_on: DF.Datetime | None
		finding: DF.Link | None
		method: DF.Data
	# end: auto-generated types

	def on_update(self):
		_clear_after_commit()

	def on_trash(self):
		_clear_after_commit()


def _clear_after_commit():
	"""Drop the firewall's cached list now and again once this change is saved, so a request in
	between cannot cache the old list."""
	import frappe

	from frappe_defender.firewall import clear_cache

	clear_cache()
	frappe.db.after_commit.add(clear_cache)
