# Copyright (c) 2026, Yasir Shaikh and contributors
# For license information, please see license.txt

from frappe.model.document import Document


class SecurityScan(Document):
	# begin: auto-generated types
	# This code is auto-generated. Do not modify anything in this block.

	from typing import TYPE_CHECKING

	if TYPE_CHECKING:
		from frappe.types import DF

		from frappe_defender.frappe_defender.doctype.security_scan_item.security_scan_item import (
			SecurityScanItem,
		)

		failed: DF.Int
		items: DF.Table[SecurityScanItem]
		passed: DF.Int
		rating: DF.Literal["Good", "Needs Attention", "At Risk"]
		scanned_on: DF.Datetime | None
		score: DF.Percent
		warnings: DF.Int
	# end: auto-generated types

	pass
