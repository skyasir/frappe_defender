# Copyright (c) 2026, Yasir Shaikh and contributors
# For license information, please see license.txt

from frappe.model.document import Document


class SecurityScanItem(Document):
	# begin: auto-generated types
	# This code is auto-generated. Do not modify anything in this block.

	from typing import TYPE_CHECKING

	if TYPE_CHECKING:
		from frappe.types import DF

		category: DF.Literal["Login", "Users", "Access", "Data", "Secrets", "Monitoring", "App code"]
		check: DF.Data | None
		detail: DF.SmallText | None
		fix_route: DF.Data | None
		how_to_fix: DF.SmallText | None
		parent: DF.Data
		parentfield: DF.Data
		parenttype: DF.Data
		severity: DF.Literal["Low", "Medium", "High", "Critical"]
		status: DF.Literal["Pass", "Warn", "Fail"]
	# end: auto-generated types

	pass
