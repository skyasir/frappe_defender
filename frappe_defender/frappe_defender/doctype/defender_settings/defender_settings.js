// Copyright (c) 2026, Yasir Shaikh and contributors
// For license information, please see license.txt

frappe.ui.form.on("Defender Settings", {
	refresh(frm) {
		frm.add_custom_button(__("Run Security Scan"), () => {
			frappe.call({
				method: "frappe_defender.tasks.scan_now",
				type: "POST",
				freeze: true,
				freeze_message: __("Checking your site..."),
				callback: (r) => r.message && frappe.set_route("Form", "Security Scan", r.message),
			});
		});
		frm.add_custom_button(__("Refresh Stored Secrets"), () => {
			frappe
				.call({ method: "frappe_defender.secret_inventory.refresh_now", type: "POST" })
				.then(() => frappe.show_alert({ message: __("Refreshing in the background"), indicator: "blue" }));
		});
	},
});
