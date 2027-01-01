# Copyright (c) 2026, Yasir Shaikh and contributors
# For license information, please see license.txt

from frappe.model.document import Document


class StoredSecret(Document):
	# begin: auto-generated types
	# This code is auto-generated. Do not modify anything in this block.

	from typing import TYPE_CHECKING

	if TYPE_CHECKING:
		from frappe.types import DF

		fieldname: DF.Data | None
		fingerprint: DF.Data | None
		first_seen: DF.Datetime | None
		last_changed: DF.Datetime | None
		last_checked: DF.Datetime | None
		location: DF.Data | None
		note: DF.SmallText | None
		reference_doctype: DF.Link | None
		reference_name: DF.DynamicLink | None
		source: DF.Literal["Site Config", "Password Field"]
		status: DF.Literal["OK", "Rotate Soon", "Rotate Now", "Not Tracked Yet"]
		still_present: DF.Check
	# end: auto-generated types

	pass
