frappe.listview_settings["Stored Secret"] = {
	add_fields: ["status", "still_present"],
	filters: [["still_present", "=", 1]],
	get_indicator(doc) {
		const color = { OK: "green", "Rotate Soon": "orange", "Rotate Now": "red", "Not Tracked Yet": "gray" }[
			doc.status
		];
		return [__(doc.status), color, `status,=,${doc.status}`];
	},
	onload(listview) {
		listview.page.add_inner_button(__("Refresh Now"), () =>
			frappe
				.call({ method: "frappe_defender.secret_inventory.refresh_now", type: "POST" })
				.then(() => frappe.show_alert({ message: __("Refreshing in the background"), indicator: "blue" })),
		);
	},
};
