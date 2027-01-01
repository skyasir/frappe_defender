# Copyright (c) 2027, Yasir Shaikh and contributors
# For license information, please see license.txt

from frappe.model.document import Document


class AppCodeFinding(Document):
	# begin: auto-generated types
	# This code is auto-generated. Do not modify anything in this block.

	from typing import TYPE_CHECKING

	if TYPE_CHECKING:
		from frappe.types import DF

		app: DF.Data
		detail: DF.SmallText | None
		fingerprint: DF.Data
		first_seen: DF.Datetime | None
		fixed_on: DF.Datetime | None
		function: DF.Data | None
		last_seen: DF.Datetime | None
		line: DF.Int
		method: DF.Data | None
		path: DF.Data
		reach: DF.Literal["none", "internet", "signed-in", "readers"]
		rule: DF.Literal["sql-injection", "raw-sql-in-api", "raw-sql", "guest-api", "missing-type-hints", "missing-permission-check", "code-from-input", "mass-assignment", "ssrf", "hardcoded-secret"]
		severity: DF.Literal["Critical", "High", "Medium", "Low"]
		snippet: DF.SmallText | None
		status: DF.Literal["Open", "Ignored", "Fixed"]
	# end: auto-generated types

	pass
