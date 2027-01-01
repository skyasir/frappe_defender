# Copyright (c) 2027, Yasir Shaikh and contributors
# For license information, please see license.txt

from frappe.model.document import Document


class APIAttempt(Document):
	"""One call to a blocked method, or one request that looked like an injection."""

	# begin: auto-generated types
	# This code is auto-generated. Do not modify anything in this block.

	from typing import TYPE_CHECKING

	if TYPE_CHECKING:
		from frappe.types import DF

		ip_address: DF.Data | None
		kind: DF.Literal["Blocked Call", "Injection Attempt"]
		method: DF.Data | None
		payload: DF.SmallText | None
		signal: DF.Data | None
		stopped: DF.Check
		user: DF.Link | None
	# end: auto-generated types

	pass
