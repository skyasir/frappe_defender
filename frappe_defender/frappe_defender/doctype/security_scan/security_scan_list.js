frappe.listview_settings["Security Scan"] = {
	get_indicator(doc) {
		const color = { Good: "green", "Needs Attention": "orange", "At Risk": "red" }[doc.rating];
		return [`${doc.score}% · ${__(doc.rating)}`, color, `rating,=,${doc.rating}`];
	},
	onload(listview) {
		listview.page.add_inner_button(__("Run Security Scan"), () =>
			frappe
				.call({ method: "frappe_defender.tasks.scan_now", type: "POST", freeze: true })
				.then((r) => frappe.set_route("Form", "Security Scan", r.message)),
		);
	},
};
