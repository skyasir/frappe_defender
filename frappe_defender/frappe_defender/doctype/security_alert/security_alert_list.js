frappe.listview_settings["Security Alert"] = {
	add_fields: ["severity", "acknowledged"],
	get_indicator(doc) {
		if (doc.acknowledged) return [__("Checked"), "gray", "acknowledged,=,1"];
		const color = { Low: "blue", Medium: "yellow", High: "orange", Critical: "red" }[doc.severity];
		return [__(doc.severity), color, `severity,=,${doc.severity}`];
	},
};
